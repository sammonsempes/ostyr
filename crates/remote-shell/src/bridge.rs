use crate::audit::escape_cut;
use crate::bridge_model::{
    BeginFault, BridgeEvent, BridgeOutcome, Ends, Live, RecordingEnd, RecordingFault, RowClose, Sealed, StaleError, StaleParts, StaleSweep,
    AUDIT_CLOSE_UNRECORDED, AUDIT_RECORDING_REFUSED, MAX_BRIDGE_EVENTS, MAX_CLOSE_ATTEMPTS, MAX_TERMINAL_SIDE, MIN_TERMINAL_SIDE,
};
use crate::error::StoreError;
use crate::open::MAX_CLOCK_SKEW_SECONDS;
use crate::open_store::{close_abandoned, close_unproved, CEILING_SECONDS};
use crate::policy::ValidatedPolicy;
use crate::recorder::{recorder_finish, recorder_send};
use crate::recorder_model::{FinishReport, Recorder, RecorderError, SendFault, RECORDER_FINISH_DEADLINE_SECONDS, RECORDER_SEND_DEADLINE_SECONDS};
use crate::recording::{chain_close, chain_open, chain_push, Direction, FrameChain, Header, Limits, Trailer, MAX_FRAME_BYTES};
use crate::recording_files_model::{FilesError, StartFault};
use crate::recording_read::{abandoned_file, header_of};
use crate::recording_read_model::AbandonedFile;
use crate::session::{session_step, CloseReason, SessionEvent, SessionState};
use crate::sign::SIGN_LIFETIME_SECONDS;
use crate::store::reason_token;
use crate::store_model::{CloseRecord, OpenRow, SessionRow};
use crate::types::{ChainHash, Seconds, SessionAudit};
use core_pg::scope::TenantScope;
use std::ops::ControlFlow;
use std::time::Duration;


/// Only a reason the frame session gives is kept; any other is the caller's mistake and never reaches the evidence.
pub fn agent_reason(reason: CloseReason) -> CloseReason {
    match reason {
        CloseReason::AgentExit
        | CloseReason::UnauthenticatedEnd
        | CloseReason::FrameError
        | CloseReason::CountMismatch
        | CloseReason::ClaimFailed
        | CloseReason::SecretExpired
        | CloseReason::ChannelDead => reason,
        CloseReason::IdleTimeout
        | CloseReason::MaxDuration
        | CloseReason::RecordingFailed
        | CloseReason::UserClose
        | CloseReason::ClockSkew
        | CloseReason::IssueFailed
        | CloseReason::Abandoned
        | CloseReason::Oversized => {
            let token = reason_token(reason);
            tracing::error!(agent_end_reason_refused = token);
            CloseReason::ChannelDead
        }
    }
}


pub fn session_event_of(event: &BridgeEvent) -> SessionEvent {
    match event {
        BridgeEvent::BrowserInput(_bytes) => SessionEvent::Input,
        BridgeEvent::AgentData(_bytes) => SessionEvent::Output,
        BridgeEvent::BrowserResize { .. } | BridgeEvent::Tick => SessionEvent::Tick,
        BridgeEvent::AgentEnded(reason) => SessionEvent::Ended(agent_reason(*reason)),
        BridgeEvent::BrowserClose => SessionEvent::UserClose,
        BridgeEvent::BrowserDead | BridgeEvent::ChannelDead => SessionEvent::ChannelDead,
    }
}


pub fn is_open(state: SessionState) -> bool {
    matches!(state, SessionState::Open { .. })
}


/// Ends the session with a terminal event; a session already closed keeps its first reason.
pub fn fail(live: &mut Live<'_>, event: SessionEvent, now: Seconds) {
    live.state = session_step(live.policy, live.state, event, now);
}


/// A timeout leaves the writer thread behind, blocked on its disk.
pub fn left_behind(fault: &RecordingFault) -> bool {
    matches!(fault, RecordingFault::Send(SendFault::Timeout))
}


/// Builds the frame and waits until the writer thread has stored it.
pub fn record(live: &mut Live<'_>, direction: Direction, bytes: &[u8], now: Seconds) -> Result<(), RecordingFault> {
    let frame = chain_push(&mut live.chain, direction, bytes, now)?;
    (live.recording.send)(&live.recording.recorder, frame, live.recording.send_deadline)?;
    Ok(())
}


/// Only a chunk whose frame is stored is forwarded; a failure on either side ends the session.
pub fn carry(live: &mut Live<'_>, direction: Direction, bytes: &[u8], now: Seconds) {
    if bytes.len() > MAX_FRAME_BYTES {
        fail(live, SessionEvent::Oversized, now);
    } else {
        match record(live, direction, bytes, now) {
            Err(fault) => {
                let cause = fault.to_string();
                tracing::warn!(recording_push_failed = cause);
                live.recording.failed = true;
                live.recording.detached = left_behind(&fault);
                fail(live, SessionEvent::RecordingFailed, now);
            }
            Ok(()) => {
                if forward(live, direction, bytes).is_err() {
                    fail(live, SessionEvent::ChannelDead, now);
                }
            }
        }
    }
}


pub fn forward(live: &mut Live<'_>, direction: Direction, bytes: &[u8]) -> Result<(), crate::bridge_model::PeerGone> {
    match direction {
        Direction::In => (live.ends.to_agent)(bytes),
        Direction::Out => (live.ends.to_browser)(bytes),
    }
}


/// A size outside 1 to 1 000 per side is refused alone: counted, never forwarded, the session goes on.
pub fn resize(live: &mut Live<'_>, (cols, rows): (u32, u32), now: Seconds) {
    let sides = MIN_TERMINAL_SIDE..=MAX_TERMINAL_SIDE;
    if !sides.contains(&cols) || !sides.contains(&rows) {
        live.resizes_refused = live.resizes_refused.saturating_add(1);
    } else if (live.ends.resize)(cols, rows).is_err() {
        fail(live, SessionEvent::ChannelDead, now);
    }
}


pub fn relay(live: &mut Live<'_>, event: &BridgeEvent, now: Seconds) {
    match event {
        BridgeEvent::AgentData(bytes) => carry(live, Direction::Out, bytes, now),
        BridgeEvent::BrowserInput(bytes) => carry(live, Direction::In, bytes, now),
        BridgeEvent::BrowserResize { cols, rows } => resize(live, (*cols, *rows), now),
        BridgeEvent::AgentEnded(_) | BridgeEvent::BrowserClose | BridgeEvent::BrowserDead | BridgeEvent::ChannelDead | BridgeEvent::Tick => {}
    }
}


/// The session's own limits decide first (`session_step`); only a session still open relays the event.
pub fn handle(live: &mut Live<'_>, event: &BridgeEvent) {
    let now = (live.ends.now)();
    live.state = session_step(live.policy, live.state, session_event_of(event), now);
    if is_open(live.state) {
        relay(live, event, now);
    }
}


/// Runs until the session closes; a bridge that outlives `MAX_BRIDGE_EVENTS` events ends `ChannelDead`.
pub fn drive(live: &mut Live<'_>, cap: u64) {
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


/// Closes with no proved recording; `file_bytes` is what the file may hold on disk, which the tenant's budget counts.
pub fn bare_outcome(ends: &mut Ends<'_>, header: &Header, reason: CloseReason, closed_at: Seconds, file_bytes: Option<u64>) -> BridgeOutcome {
    let at = closed_at.max(header.opened_at);
    let attempts = close_with_retry(&mut || (ends.close_bare)(reason, at, file_bytes));
    let row = settled(ends, &header.session_id, attempts);
    BridgeOutcome {
        reason,
        trailer_reason: reason_token(reason).to_owned(),
        final_hash: None,
        frames: 0,
        bytes: 0,
        row,
        resizes_refused: 0,
        recorder_detached: false,
        start_refusal: None,
    }
}


/// A final hash is trusted only when the thread reports no error and exactly the bytes the chain produced.
pub fn verdict(report: FinishReport, chain_bytes: u64, final_hash: ChainHash) -> Sealed {
    match report {
        FinishReport::Finished(written) if written.error.is_none() && written.bytes_written == chain_bytes => Sealed {
            final_hash: Some(final_hash),
            detached: false,
        },
        FinishReport::Finished(written) => {
            let kind = written.error.map(|error| format!("{error:?}")).unwrap_or_else(|| "short".to_owned());
            tracing::warn!(recording_file_untrusted = kind);
            Sealed {
                final_hash: None,
                detached: false,
            }
        }
        FinishReport::Detached => Sealed {
            final_hash: None,
            detached: true,
        },
        FinishReport::Lost => Sealed {
            final_hash: None,
            detached: false,
        },
    }
}


/// A recorder that already failed gets no trailer.
pub fn store_trailer(chain: &mut FrameChain, recording: &RecordingEnd, trailer_reason: &str, at: Seconds) -> Result<ChainHash, RecordingFault> {
    if recording.failed {
        Err(RecordingFault::AlreadyFailed)
    } else {
        let (frame, final_hash) = chain_close(chain, trailer_reason, at)?;
        (recording.send)(&recording.recorder, frame, recording.send_deadline)?;
        Ok(final_hash)
    }
}


/// The trailer is stored first, then the thread is asked to finish.
pub fn seal(chain: &mut FrameChain, recording: RecordingEnd, trailer_reason: &str, at: Seconds) -> Sealed {
    match store_trailer(chain, &recording, trailer_reason, at) {
        Ok(final_hash) => verdict((recording.finish)(recording.recorder, recording.finish_deadline), chain.bytes, final_hash),
        Err(fault) => {
            let cause = fault.to_string();
            tracing::warn!(recording_trailer_failed = cause);
            Sealed {
                final_hash: None,
                detached: recording.detached || left_behind(&fault),
            }
        }
    }
}


/// The caller is told first, then the trailer, the final hash and the one close of the register row; no proved recording means a recording-less close.
pub fn finish(live: Live<'_>) -> BridgeOutcome {
    let Live {
        header,
        mut chain,
        recording,
        mut ends,
        state,
        resizes_refused,
        ..
    } = live;
    let reason = reason_of(state);
    (ends.ended)(reason);
    let trailer_reason = reason_token(reason);
    let at = (ends.now)().max(chain.last_at);
    let sealed = seal(&mut chain, recording, trailer_reason, at);
    match sealed.final_hash {
        Some(final_hash) => {
            let record = CloseRecord {
                header: header.clone(),
                reason,
                trailer: Trailer {
                    seq: chain.next_seq.saturating_sub(1),
                    at,
                    reason: trailer_reason.to_owned(),
                },
                final_hash,
                frames: chain.next_seq,
                bytes: chain.bytes,
            };
            let attempts = close_with_retry(&mut || (ends.close_row)(&record));
            let row = settled(&mut ends, &header.session_id, attempts);
            BridgeOutcome {
                reason,
                trailer_reason: trailer_reason.to_owned(),
                final_hash: Some(final_hash),
                frames: chain.next_seq,
                bytes: chain.bytes,
                row,
                resizes_refused,
                recorder_detached: false,
                start_refusal: None,
            }
        }
        None => {
            let bare = bare_outcome(&mut ends, &header, CloseReason::RecordingFailed, at, Some(chain.bytes));
            BridgeOutcome {
                frames: chain.next_seq,
                bytes: chain.bytes,
                resizes_refused,
                recorder_detached: sealed.detached,
                ..bare
            }
        }
    }
}


/// The production recording side: the real queue calls and the pinned deadlines.
pub fn production_recording(recorder: Recorder) -> RecordingEnd {
    RecordingEnd {
        recorder,
        send: recorder_send,
        finish: recorder_finish,
        send_deadline: Duration::from_secs(RECORDER_SEND_DEADLINE_SECONDS),
        finish_deadline: Duration::from_secs(RECORDER_FINISH_DEADLINE_SECONDS),
        failed: false,
        detached: false,
    }
}


/// Only a refused thread comes after the file was made, still empty.
pub fn left_on_disk(refused: &StartFault) -> Option<u64> {
    matches!(refused, StartFault::Recorder(RecorderError::Spawn(_kind))).then_some(0)
}


/// A session that no recording could start for is audited; any other header fault has its own trace.
pub fn refusal_of(cause: &RecordingFault, audit: &mut SessionAudit<'_>, session_id: &str) -> Option<String> {
    match cause {
        RecordingFault::Start(refused) => {
            audit(AUDIT_RECORDING_REFUSED, session_id);
            Some(refused.to_string())
        }
        RecordingFault::Chain(_) | RecordingFault::Send(_) | RecordingFault::AlreadyFailed => None,
    }
}


/// The header frame is stored first; a recorder that did not start, or a header it cannot store, ends the session before any event.
pub fn begin(header: &Header, limits: Limits, started: Result<RecordingEnd, StartFault>) -> Result<(FrameChain, RecordingEnd), BeginFault> {
    let unsent = |cause: RecordingFault, file_bytes: Option<u64>| BeginFault {
        cause,
        frames: 0,
        bytes: 0,
        file_bytes,
    };
    let recording = started.map_err(|error| {
        let file_bytes = left_on_disk(&error);
        unsent(error.into(), file_bytes)
    })?;
    let (chain, frame) = chain_open(header, limits).map_err(|error| unsent(error.into(), Some(0)))?;
    (recording.send)(&recording.recorder, frame, recording.send_deadline).map_err(|fault| BeginFault {
        cause: fault.into(),
        frames: chain.next_seq,
        bytes: chain.bytes,
        file_bytes: Some(chain.bytes),
    })?;
    Ok((chain, recording))
}


/// Drives one session: header first, every byte stored in the recording before it is forwarded, one close of the register row at the end.
pub fn run_bridge<'run>(
    policy: &'run ValidatedPolicy,
    header: &Header,
    limits: Limits,
    started: Result<RecordingEnd, StartFault>,
    ends: Ends<'run>,
) -> BridgeOutcome {
    run_bridge_capped(policy, header, limits, started, ends, MAX_BRIDGE_EVENTS)
}


/// `run_bridge` with its event cap given, so a test reaches the cap without a billion events.
pub fn run_bridge_capped<'run>(
    policy: &'run ValidatedPolicy,
    header: &Header,
    limits: Limits,
    started: Result<RecordingEnd, StartFault>,
    mut ends: Ends<'run>,
    cap: u64,
) -> BridgeOutcome {
    match begin(header, limits, started) {
        Ok((chain, recording)) => {
            let mut live = Live {
                policy,
                header: header.clone(),
                chain,
                recording,
                ends,
                state: SessionState::Open {
                    opened_at: header.opened_at,
                    last_activity: header.opened_at,
                },
                resizes_refused: 0,
            };
            drive(&mut live, cap);
            finish(live)
        }
        Err(refused) => {
            (ends.ended)(CloseReason::RecordingFailed);
            let cause = refused.cause.to_string();
            tracing::warn!(recording_header_failed = cause);
            let at = (ends.now)();
            let start_refusal = refusal_of(&refused.cause, ends.audit, &header.session_id);
            let bare = bare_outcome(&mut ends, header, CloseReason::RecordingFailed, at, refused.file_bytes);
            BridgeOutcome {
                frames: refused.frames,
                bytes: refused.bytes,
                recorder_detached: left_behind(&refused.cause),
                start_refusal,
                ..bare
            }
        }
    }
}


/// The last second the session may still run: its own signed bounds, or the largest possible when no order was signed; `None` on overflow.
pub fn deadline_of(open: &OpenRow) -> Option<Seconds> {
    let (latest_start, longest) = match open.bounds {
        Some(signed) => (Some(signed.expires_at), signed.max_seconds),
        None => (open.row.opened_at.checked_add(SIGN_LIFETIME_SECONDS), CEILING_SECONDS),
    };
    latest_start
        .and_then(|time| time.checked_add(longest))
        .and_then(|time| time.checked_add(MAX_CLOCK_SKEW_SECONDS))
}


/// An open row past its own deadline is a crashed bridge's; the live policy has no say.
pub fn is_stale(open: &OpenRow, now: Seconds) -> bool {
    open.row.closed_at.is_none() && deadline_of(open).is_some_and(|limit| now > limit)
}


/// Closes one stale row with what its file proves; a file that is not this session's gives the row neither hash nor size.
async fn close_stale_row(parts: &mut StaleParts<'_, '_>, scope: &TenantScope, row: &SessionRow, now: Seconds) -> Result<AbandonedFile, StaleError> {
    let file = abandoned_file(parts.dir, &header_of(scope, row))?;
    match &file {
        AbandonedFile::Proved { part, size } => close_abandoned(&mut parts.exec, scope, &row.session_id, part, *size, now).await?,
        AbandonedFile::NoHeader { size } => {
            close_unproved(&mut parts.exec, scope, &row.session_id, CloseReason::Abandoned, now, Some(*size)).await?;
        }
        AbandonedFile::Absent | AbandonedFile::NotRegular | AbandonedFile::Foreign => {
            close_unproved(&mut parts.exec, scope, &row.session_id, CloseReason::Abandoned, now, None).await?;
        }
    }
    Ok(file)
}


pub fn tally_closed(sweep: &mut StaleSweep, file: &AbandonedFile) {
    sweep.closed += 1;
    match file {
        AbandonedFile::Proved { .. } => {}
        AbandonedFile::NoHeader { .. } => sweep.no_header += 1,
        AbandonedFile::Absent => sweep.abandoned_no_file += 1,
        AbandonedFile::NotRegular => sweep.not_regular += 1,
        AbandonedFile::Foreign => sweep.foreign += 1,
    }
}


pub fn tally_kept(sweep: &mut StaleSweep, error: &StaleError) {
    let count = match error {
        StaleError::Store(StoreError::AlreadyClosed { .. }) => &mut sweep.already_closed,
        StaleError::Files(FilesError::BadSessionId) => &mut sweep.bad_id,
        _other => &mut sweep.failed,
    };
    *count += 1;
}


/// Closes every stale row of `open_rows` as `abandoned`, once each, on a blocking thread; a row that fails is counted and the sweep goes on.
pub async fn close_stale(mut parts: StaleParts<'_, '_>, scope: &TenantScope, rows: &[OpenRow], now: Seconds) -> StaleSweep {
    let mut sweep = StaleSweep::default();
    for row in rows.iter().filter(|open| is_stale(open, now)).map(|open| &open.row) {
        let shell = escape_cut(&row.session_id);
        match close_stale_row(&mut parts, scope, row, now).await {
            Ok(file) => {
                if matches!(file, AbandonedFile::Foreign | AbandonedFile::NotRegular) {
                    let found = format!("{file:?}");
                    tracing::error!(shell_id = shell, abandoned_file_refused = found);
                }
                tally_closed(&mut sweep, &file);
            }
            Err(error) => {
                let cause = error.to_string();
                tracing::error!(shell_id = shell, stale_close_failed = cause);
                tally_kept(&mut sweep, &error);
            }
        }
    }
    sweep
}
