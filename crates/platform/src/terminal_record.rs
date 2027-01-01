//! The recorder's side of one joined terminal: every byte goes through remote-shell's `run_bridge` on its own blocking thread, recorded before it is forwarded.
#![cfg(unix)]


use crate::commands::{audit_record, Caller};
use crate::remote_desktop::AUDIT_CLOSED;
use crate::shell_open::ShellPath;
use crate::terminal_bridge::{
    close_unproved_row, retry_row, BridgeError, POLL_MILLIS, ROW_CLOSE_ATTEMPTS, ROW_CLOSE_LIMIT_SECONDS, ROW_CLOSE_PAUSE_MILLIS,
};
use crate::terminal_caps::{start_recording, Joined, QueuedItem, Reservation};
use crate::terminal_socket::{PumpEnd, SessionSide};
use crate::terminal_wire::ClientItem;
use crate::types::{AppendFn, OpenAnswer, OpenRecordingFn, RowAttempt};
use agent_command::types::BoxError;
use core_api::types::{SharedListener, SharedState};
use core_audit::model::Outcome;
use core_config::reload::{current_config, ReloadEngine};
use core_pg::error::PgError;
use core_pg::scope::{tenant_scope, TenantScope};
use remote_shell::backend::pg_store_fn;
use remote_shell::bridge::run_bridge;
use remote_shell::bridge_model::{BridgeEvent, BridgeOutcome, Ends, PeerGone, AUDIT_CLOSE_UNRECORDED};
use remote_shell::error::{PolicyError, StoreError};
use remote_shell::frames_model::AgentItem;
use remote_shell::policy::{policy_of, validate_policy, ShellPolicy, ValidatedPolicy};
use remote_shell::recorder_model::{RecorderSlots, RECORDER_SEND_DEADLINE_SECONDS};
use remote_shell::recording::{Header, Limits};
use remote_shell::recording_files::discard_empty;
use remote_shell::recording_files_model::{FilesError, RecordingDir, ReservedRecording, StartFault};
use remote_shell::recording_read::header_of;
use remote_shell::recording_start::{open_recording, reserve_recording};
use remote_shell::serve::get_session;
use remote_shell::session::CloseReason;
use remote_shell::store::register_close;
use remote_shell::store_model::CloseRecord;
use remote_shell::types::{Seconds, SharedStore};
use siem_ingest::nats::millis;
use std::cell::Cell;
use std::io::{self, ErrorKind};
use std::mem::take;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::runtime::Handle;
use tokio::sync::mpsc::error::SendTimeoutError;
use tokio::sync::mpsc::{Receiver, Sender, WeakSender};
use tokio::sync::oneshot::error::RecvError;
use tokio::sync::{oneshot, OwnedSemaphorePermit};
use tokio::task::spawn_blocking;
use tokio::time::{interval, sleep, timeout_at, Instant, Interval};
use zeroize::Zeroizing;


/// A recorded chunk waits this long for room towards its peer; past it the session ends.
pub const FORWARD_SECONDS: u64 = 10;


/// What a refused policy names as its file: the bounds come from the signed order.
pub const SIGNED_POLICY: &str = "the signed order";


/// The one text of a lost recording thread: a panic's own words are never read.
pub const RECORDER_LOST: &str = "the recording thread ended without its result";


/// What every recorder of the process shares, and the ends a test replaces.
#[derive(Clone)]
pub struct RecorderParts {
    pub policy: Arc<ReloadEngine<ValidatedPolicy>>,
    pub dir: Arc<RecordingDir>,
    pub slots: RecorderSlots,
    pub limits: Limits,
    pub open: OpenRecordingFn,
    pub store: SharedStore,
    pub listener: SharedListener,
    pub append: AppendFn,
}


/// Why a joined session was not recorded to its end by this recorder.
#[derive(Debug, Error)]
pub enum RecordError {
    #[error("the bounds of the session are not a valid policy")]
    Policy(#[from] PolicyError),
    #[error("the bridge is already closing the session")]
    Closing,
    #[error("{RECORDER_LOST}")]
    Lost,
}


/// What the recorder waits on between two events; the room of the last item is held until the next call, so until it is recorded and forwarded.
pub struct Source {
    pub items: Receiver<QueuedItem>,
    pub input: Receiver<ClientItem>,
    pub pump_end: oneshot::Receiver<PumpEnd>,
    pub client_end: oneshot::Receiver<CloseReason>,
    pub ticker: Interval,
    pub room: Option<OwnedSemaphorePermit>,
}


/// The two ends the recorder tells, and the output whose drop makes the pump say its last words.
pub struct Farewell {
    pub agent_end: oneshot::Sender<CloseReason>,
    pub end: oneshot::Sender<CloseReason>,
    pub output: Sender<Zeroizing<Vec<u8>>>,
}


/// All one recording thread runs on; `made` says that a file exists, for whoever closes the row after a panic.
pub struct Work {
    pub parts: RecorderParts,
    pub joined: Joined,
    pub side: SessionSide,
    pub policy: ValidatedPolicy,
    pub header: Header,
    pub reserved: Result<ReservedRecording, StartFault>,
    pub made: Arc<AtomicBool>,
}


/// The production parts: the held directory and the one slot count of the runtime, and the module's own store.
pub fn recorder_parts(path: &ShellPath) -> RecorderParts {
    let runtime = &path.runtime;
    RecorderParts {
        policy: Arc::clone(&runtime.policy),
        dir: Arc::clone(&runtime.recordings),
        slots: runtime.slots.clone(),
        limits: Limits::default(),
        open: Arc::new(open_recording),
        store: pg_store_fn(&path.engine, &path.permits),
        listener: runtime.listener.clone(),
        append: runtime.commands.append,
    }
}


/// The policy of one session: a maximum raised since the signature never outlives the signed one, on which the stale sweep counts.
pub fn session_policy(live: &ValidatedPolicy, signed_seconds: u64) -> Result<ValidatedPolicy, PolicyError> {
    let policy = policy_of(live);
    let bounded = ShellPolicy {
        max_duration_seconds: policy.max_duration_seconds.min(signed_seconds),
        ..policy.clone()
    };
    validate_policy(&bounded, SIGNED_POLICY)
}


pub fn seconds_of(clock: u64) -> Seconds {
    Seconds::try_from(clock).unwrap_or(Seconds::MAX)
}


/// The refusal of a store call cut by its one deadline.
pub fn out_of_time() -> StoreError {
    StoreError::Pg(PgError::StatementTimeout {
        seconds: ROW_CLOSE_LIMIT_SECONDS,
    })
}


/// The register row, whose own fields the header carries, then the slot and the budget.
pub async fn reserve_once(parts: &RecorderParts, scope: &TenantScope, session: &str) -> Result<(Header, ReservedRecording), StartFault> {
    let mut exec = |held: &TenantScope, statement| (parts.store)(held.clone(), statement);
    let row = get_session(&mut exec, scope, session).await?.ok_or(StartFault::NotOpen)?;
    let reserved = reserve_recording(&mut exec, scope, &parts.slots, session, &parts.limits).await?;
    Ok((header_of(scope, &row), reserved))
}


/// Only a busy pool is worth another try: every other refusal is final.
pub fn pool_busy(outcome: &Result<(Header, ReservedRecording), StartFault>) -> bool {
    matches!(outcome, Err(StartFault::Store(StoreError::Lease(alerts::error::StoreError::Busy))))
}


pub async fn reserve_tries(parts: &RecorderParts, scope: &TenantScope, session: &str) -> Result<(Header, ReservedRecording), StartFault> {
    let mut outcome = reserve_once(parts, scope, session).await;
    let mut attempts = 1;
    while pool_busy(&outcome) && attempts < ROW_CLOSE_ATTEMPTS {
        sleep(millis(ROW_CLOSE_PAUSE_MILLIS)).await;
        outcome = reserve_once(parts, scope, session).await;
        attempts += 1;
    }
    outcome
}


/// The right to one recording file, all the tries under one deadline.
pub async fn reserve_in_time(parts: &RecorderParts, tenant: &str, session: &str) -> Result<(Header, ReservedRecording), StartFault> {
    let scope = tenant_scope(tenant).map_err(StoreError::from)?;
    let deadline = Instant::now() + Duration::from_secs(ROW_CLOSE_LIMIT_SECONDS);
    timeout_at(deadline, reserve_tries(parts, &scope, session))
        .await
        .unwrap_or_else(|_elapsed| Err(out_of_time().into()))
}


/// The header of a session that no recording starts for: it is never written, only its ids are read.
pub fn unwritten_header(joined: &Joined) -> Header {
    Header {
        session_id: joined.session.clone(),
        tenant: joined.tenant.clone(),
        requester: joined.requester.clone(),
        asset: String::new(),
        ticket: String::new(),
        opened_at: 0,
    }
}


/// Only the client's own close is `user_close`; a pump gone for any other cause is a dead browser, and the pump logs the precise word.
pub fn pump_event(end: Result<PumpEnd, RecvError>) -> BridgeEvent {
    if end == Ok(PumpEnd::ClientClosed) {
        BridgeEvent::BrowserClose
    } else {
        BridgeEvent::BrowserDead
    }
}


pub fn agent_event(item: AgentItem) -> BridgeEvent {
    match item {
        AgentItem::Data(mut bytes) => BridgeEvent::AgentData(take(&mut *bytes)),
        AgentItem::Attached | AgentItem::Tick | AgentItem::Ended { .. } => BridgeEvent::Tick,
    }
}


pub fn client_event(item: ClientItem) -> BridgeEvent {
    match item {
        ClientItem::Data(mut bytes) => BridgeEvent::BrowserInput(take(&mut *bytes)),
        ClientItem::Resize { cols, rows } => BridgeEvent::BrowserResize {
            cols: u32::from(cols),
            rows: u32::from(rows),
        },
    }
}


/// The agent's queued items come before its end, whose reason is the one it tells, never one read from the closed channel.
pub async fn next_agent(
    items: &mut Receiver<QueuedItem>,
    client_end: &mut oneshot::Receiver<CloseReason>,
) -> (BridgeEvent, Option<OwnedSemaphorePermit>) {
    match items.recv().await {
        Some(QueuedItem { item, room }) => (agent_event(item), room),
        None => (BridgeEvent::AgentEnded(client_end.await.unwrap_or(CloseReason::ChannelDead)), None),
    }
}


/// What `run_bridge` handles next. The pump's end comes first, or a user's close would read as the agent's; then the tick, so a flood never hides the durations; then either side, at random. A session that has ended takes no more input.
pub async fn next_event(source: &mut Source, to_agent: &Sender<ClientItem>) -> BridgeEvent {
    let Source {
        items,
        input,
        pump_end,
        client_end,
        ticker,
        room,
    } = source;
    drop(room.take());
    let listening = !to_agent.is_closed();
    let either = async {
        tokio::select! {
            (event, held) = next_agent(items, client_end) => {
                *room = held;
                event
            }
            Some(item) = input.recv(), if listening => client_event(item),
        }
    };
    tokio::select! {
        biased;
        end = pump_end => pump_event(end),
        _tick = ticker.tick() => BridgeEvent::Tick,
        event = either => event,
    }
}


/// Waits for room at most `FORWARD_SECONDS`. A peer that no longer listens is no fault here: it tells its own end, which the next event reads.
pub async fn send_in_time<Item>(peer: &Sender<Item>, item: Item) -> Result<(), PeerGone> {
    match peer.send_timeout(item, Duration::from_secs(FORWARD_SECONDS)).await {
        Err(SendTimeoutError::Timeout(_)) => Err(PeerGone),
        Ok(()) | Err(SendTimeoutError::Closed(_)) => Ok(()),
    }
}


/// Output for the client, while the session has not said farewell.
pub async fn show(output: &WeakSender<Zeroizing<Vec<u8>>>, bytes: &[u8]) -> Result<(), PeerGone> {
    let peer = output.upgrade().ok_or(PeerGone)?;
    send_in_time(&peer, Zeroizing::new(bytes.to_vec())).await
}


pub fn resize_item(cols: u32, rows: u32) -> Result<ClientItem, PeerGone> {
    let side = |length: u32| u16::try_from(length).map_err(|_too_wide| PeerGone);
    Ok(ClientItem::Resize {
        cols: side(cols)?,
        rows: side(rows)?,
    })
}


/// Tells both sides why the session is over, before the disk is waited for: the agent first, then the client, whose pump ends once the output is dropped.
pub fn say_farewell(farewell: Option<Farewell>, reason: CloseReason) {
    if let Some(Farewell { agent_end, end, output }) = farewell {
        let agent_heard = agent_end.send(reason).is_ok();
        let client_heard = end.send(reason).is_ok();
        drop(output);
        tracing::debug!(agent_heard, client_heard, "terminal session over");
    }
}


/// A row found closed stays closed and is no failure: an earlier try may have committed and lost its answer.
pub fn row_outcome(outcome: Result<(), BridgeError>) -> Result<(), StoreError> {
    match outcome {
        Ok(()) => Ok(()),
        Err(BridgeError::Row(StoreError::AlreadyClosed { .. })) => {
            tracing::warn!(terminal_row_close_failed = "already_closed");
            Ok(())
        }
        Err(BridgeError::Row(error)) => Err(error),
        Err(BridgeError::Scope(error)) => Err(error.into()),
        Err(_out_of_time) => Err(out_of_time()),
    }
}


/// One close of the row: `run_bridge` tries it three times, and the first call sets the deadline of them all.
pub async fn close_in_time(deadline: &Cell<Option<Instant>>, attempt: &mut RowAttempt<'_>) -> Result<(), StoreError> {
    let limit = deadline
        .get()
        .unwrap_or_else(|| Instant::now() + Duration::from_secs(ROW_CLOSE_LIMIT_SECONDS));
    deadline.set(Some(limit));
    row_outcome(retry_row(attempt, limit).await)
}


/// Closes the row with the recording's own identity.
pub async fn close_proved_row(store: &SharedStore, record: &CloseRecord) -> Result<(), BridgeError> {
    let scope = tenant_scope(&record.header.tenant).map_err(BridgeError::Scope)?;
    let mut exec = |held: &TenantScope, statement| store(held.clone(), statement);
    register_close(&mut exec, &scope, &record.header.session_id, record)
        .await
        .map_err(BridgeError::Row)
}


/// The process audit log, with the requester as actor and the session as request id.
pub fn append_session(parts: &RecorderParts, requester: &str, action: &str, session: &str) -> Result<(), BoxError> {
    let app: &SharedState = parts.listener.state.get().ok_or_else(|| io::Error::other(AUDIT_CLOSED))?;
    let caller = Caller {
        app: Arc::clone(app),
        identity: app.identity.load_full(),
        request_id: session.to_owned(),
        user: requester.to_owned(),
        append: parts.append,
        note: Vec::new(),
    };
    audit_record(&caller, action, Outcome::Failure, session, vec![("shell_id", session.to_owned())])
}


/// Audits one event of a session; a failed append is one error, the session goes on to its end.
pub fn audit_session(parts: &RecorderParts, requester: &str, action: &str, session: &str) {
    if let Err(error) = append_session(parts, requester, action, session) {
        let cause = error.to_string();
        tracing::error!(session, action, terminal_audit_failed = cause);
    }
}


/// Makes the file on a thread of its own: a frozen disk holds that thread for as long as it likes, and with it the session's place in the caps and its recorder slot. An answer nobody waits for any more removes the file it made, and only that one.
pub fn open_apart(parts: &RecorderParts, slot: ReservedRecording, session: &str, place: Arc<Reservation>) -> oneshot::Receiver<OpenAnswer> {
    let (answer, opened) = oneshot::channel();
    let (open, dir, id) = (Arc::clone(&parts.open), Arc::clone(&parts.dir), session.to_owned());
    spawn_blocking(move || {
        if let Err(Ok(unwanted)) = answer.send(open(&dir, slot)) {
            drop(unwanted);
            discard_empty(&dir, &id);
        }
        drop(place);
    });
    opened
}


/// The deadline has passed: nobody can answer any more, then an answer that came just before is still used.
pub fn last_look(opened: &mut oneshot::Receiver<OpenAnswer>) -> OpenAnswer {
    opened.close();
    opened
        .try_recv()
        .unwrap_or_else(|_unanswered| Err(FilesError::Create(ErrorKind::TimedOut).into()))
}


/// The open's answer, or a refusal by name: no answer by the deadline, or a thread that panicked, whose own words are never read.
pub async fn opened_in_time(mut opened: oneshot::Receiver<OpenAnswer>, deadline: Instant, session: &str) -> OpenAnswer {
    match timeout_at(deadline, &mut opened).await {
        Ok(Ok(answer)) => answer,
        Ok(Err(_panicked)) => {
            tracing::error!(session, terminal_recorder_lost = RECORDER_LOST);
            Err(FilesError::Create(ErrorKind::Other).into())
        }
        Err(_elapsed) => last_look(&mut opened),
    }
}


/// The whole life of one recording, on a blocking thread: the file, the bridge, the row. The session's slot is held until it returns, so a hung disk never frees one.
pub fn run_recorder(work: Work) -> BridgeOutcome {
    let Work {
        parts,
        joined,
        side,
        policy,
        header,
        reserved,
        made,
    } = work;
    let Joined {
        requester,
        items,
        input: to_agent,
        agent_end,
        client_end,
        clock,
        reservation,
        ..
    } = joined;
    let SessionSide {
        input,
        output,
        end,
        pump_end,
    } = side;
    let runtime = Handle::current();
    let started = reserved.and_then(|slot| {
        let deadline = Instant::now() + Duration::from_secs(RECORDER_SEND_DEADLINE_SECONDS);
        let opened = open_apart(&parts, slot, &header.session_id, Arc::clone(&reservation));
        runtime.block_on(opened_in_time(opened, deadline, &header.session_id))
    });
    made.store(started.is_ok(), Ordering::SeqCst);
    let mut source = Source {
        items,
        input,
        pump_end,
        client_end,
        ticker: interval(millis(POLL_MILLIS)),
        room: None,
    };
    let to_client = output.downgrade();
    let mut farewell = Some(Farewell { agent_end, end, output });
    let deadline = Cell::new(None);
    let store = &parts.store;
    let (tenant, session) = (header.tenant.as_str(), header.session_id.as_str());
    run_bridge(
        &policy,
        &header,
        parts.limits,
        started,
        Ends {
            next_event: &mut || runtime.block_on(next_event(&mut source, &to_agent)),
            now: &mut || seconds_of(clock()),
            to_agent: &mut |bytes| runtime.block_on(send_in_time(&to_agent, ClientItem::Data(Zeroizing::new(bytes.to_vec())))),
            to_browser: &mut |bytes| runtime.block_on(show(&to_client, bytes)),
            resize: &mut |cols, rows| runtime.block_on(send_in_time(&to_agent, resize_item(cols, rows)?)),
            close_row: &mut |record| runtime.block_on(close_in_time(&deadline, &mut || Box::pin(close_proved_row(store, record)))),
            close_bare: &mut |reason, at, bytes| {
                runtime.block_on(close_in_time(&deadline, &mut || {
                    Box::pin(close_unproved_row(store, (tenant, session), reason, at, bytes))
                }))
            },
            audit: &mut |action, session_id| audit_session(&parts, &requester, action, session_id),
            ended: &mut |reason| say_farewell(farewell.take(), reason),
        },
    )
}


/// Closes the row of a recording thread that panicked. Its file may hold up to the cap: the tenant's budget counts all of it.
pub async fn close_lost_row(parts: &RecorderParts, header: &Header, now: u64, made: bool) {
    let session = header.session_id.as_str();
    tracing::error!(session, terminal_recorder_lost = RECORDER_LOST);
    let bytes = made.then_some(parts.limits.max_recording_bytes);
    let at = seconds_of(now).max(header.opened_at);
    let ids = (header.tenant.as_str(), session);
    let deadline = Instant::now() + Duration::from_secs(ROW_CLOSE_LIMIT_SECONDS);
    let tried = retry_row(
        &mut || Box::pin(close_unproved_row(&parts.store, ids, CloseReason::RecordingFailed, at, bytes)),
        deadline,
    )
    .await;
    if let Err(error) = row_outcome(tried) {
        let cause = error.to_string();
        tracing::error!(session, terminal_row_left_open = cause);
        audit_session(parts, &header.requester, AUDIT_CLOSE_UNRECORDED, session);
    }
}


/// The bridge closes the row itself: nothing of the session is touched, the client only hears the bridge's reason.
pub async fn hear_the_bridge(mut joined: Joined, side: SessionSide) {
    let reason = (&mut joined.client_end).await.unwrap_or(CloseReason::ChannelDead);
    let client_heard = side.end.send(reason).is_ok();
    tracing::warn!(client_heard, "terminal joined too late to be recorded");
}


/// Records one joined session from its first byte to its row close. The swap to recorded comes before any wait: only then is the row this recorder's to close.
pub async fn record_session(parts: RecorderParts, joined: Joined, side: SessionSide) -> Result<BridgeOutcome, RecordError> {
    let policy = session_policy(&current_config(&parts.policy), joined.max_seconds)?;
    if start_recording(&joined.state) {
        let _held = Arc::clone(&joined.reservation);
        let clock = Arc::clone(&joined.clock);
        let (header, reserved) = match reserve_in_time(&parts, &joined.tenant, &joined.session).await {
            Ok((header, slot)) => (header, Ok(slot)),
            Err(refused) => (unwritten_header(&joined), Err(refused)),
        };
        let made = Arc::new(AtomicBool::new(false));
        let work = Work {
            parts: parts.clone(),
            joined,
            side,
            policy,
            header: header.clone(),
            reserved,
            made: Arc::clone(&made),
        };
        match spawn_blocking(move || run_recorder(work)).await {
            Ok(outcome) => Ok(outcome),
            Err(_panicked_or_cancelled) => {
                close_lost_row(&parts, &header, clock(), made.load(Ordering::SeqCst)).await;
                Err(RecordError::Lost)
            }
        }
    } else {
        hear_the_bridge(joined, side).await;
        Err(RecordError::Closing)
    }
}
