use crate::commands::{audit_text, Site};
use crate::commands_site::{capture, logged};
use crate::shell_open::{production_path_of, shell_site};
use crate::terminal_bridge::{bridge_after_a_step_back, stalled_bridge, stalled_bridge_ends, SteppedBridge};
use crate::terminal_register::{held, sql_store};
use crate::terminal_socket::{frame, frame_declaring, rig, typed, BINARY, CONTINUATION, PING};
use crate::types::{CloseAnswer, Recorded, Refuse, RegisterSeen, TestError, TestResult};
use core_api::server::new_listener;
use core_config::reload::{open_engine, ReloadEngine};
use core_pg::error::PgError;
use platform::command_approval::policy_state;
use platform::terminal_bridge::BridgeError;
use platform::terminal_caps::{
    close_unrecorded, join, live_count, new_table, reserve, session_sides, AgentSide, CapLimits, CapTable, Joined, LiveKey, QueuedItem, Reservation,
    SessionTerms, STATE_RECORDED,
};
use platform::terminal_record::{
    agent_event, audit_session, client_event, last_look, next_event, open_apart, opened_in_time, pool_busy, pump_event, record_session,
    recorder_parts, reserve_once, resize_item, row_outcome, say_farewell, seconds_of, send_in_time, session_policy, show, Farewell, RecordError,
    RecorderParts, Source, RECORDER_LOST,
};
use platform::terminal_socket::{terminal_channels, PumpEnd, PumpEnds, SessionSide};
use platform::terminal_wire::ClientItem;
use remote_shell::bridge_model::{BridgeEvent, BridgeOutcome, PeerGone, RowClose};
use remote_shell::error::StoreError;
use remote_shell::frames_model::AgentItem;
use remote_shell::policy::{policy_of, validate_policy, ShellPolicy, ValidatedPolicy};
use remote_shell::recorder::start_recorder;
use remote_shell::recorder_model::{RecorderSlots, MAX_RECORDER_THREADS};
use remote_shell::recording::{read_recording, Direction, Limits, Recording, DEFAULT_MAX_RECORDING_BYTES};
use remote_shell::recording_files::open_recording_dir;
use remote_shell::recording_files_model::{FilesError, StartFault, RECORDING_BUDGET_BYTES_PER_TENANT};
use remote_shell::recording_start::open_recording;
use remote_shell::session::CloseReason;
use remote_shell::store_model::{Cell, Param, Statement};
use remote_shell::types::{SharedStore, StoreFuture};
use std::fs::{self, File, Permissions};
use std::future::pending;
use std::io::{self, ErrorKind, Write};
use std::mem::discriminant;
use std::os::unix::fs::PermissionsExt;
use std::panic::resume_unwind;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver as GateReceiver, Sender as GateSender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, UNIX_EPOCH};
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc::{Receiver, Sender};
use tokio::sync::{mpsc, oneshot, Semaphore};
use tokio::task::yield_now;
use tokio::time::{advance, interval, Instant};
use zeroize::Zeroizing;


const TENANT: &str = "acme";


const SESSION: &str = "0123456789abcdef0123456789abcdef";


const REQUESTER: &str = "alice";


const START: u64 = 1_000;


/// The idle and longest durations of the bench's policy file, and the longest one its order signed.
const IDLE: u64 = 60;


const LIVE_LONGEST: u64 = 4_000;


const SIGNED: u64 = 120;


const PRIVATE_DIR: u32 = 0o700;


const TURNS: u32 = 30_000;


const TURN: Duration = Duration::from_millis(1);


const HANG_GUARD: Duration = Duration::from_secs(30);


/// The production bounds, written out: a changed constant fails the test that uses it.
const FORWARD_LIMIT: Duration = Duration::from_secs(10);


const ROW_LIMIT: Duration = Duration::from_secs(20);


/// What one write to the recording disk may take, the file's creation included.
const DISK_LIMIT: Duration = Duration::from_secs(5);


const RETRIES: usize = 40;


const PAUSE: Duration = Duration::from_millis(250);


const SECOND: Duration = Duration::from_secs(1);


const QUEUED: usize = 32;


/// The window holds the first tick and these.
const KEYS_THAT_LEAVE: usize = 3;


const ROOM: usize = 100;


const ROW_COLUMNS_AFTER_OPEN: usize = 8;


const HALF: u64 = 2;


const REFUSED_STARTS: usize = 4;


/// The tick due at once and the one of the second that passed.
const TICKS_READ: u32 = 2;


const ROWS: u16 = 2;


const MARKER: &str = "peer-bytes-marker";


const OLD_FILE: &[u8] = b"a recording that must never be rewritten";


/// One close the register received; `file_bytes` is there for an unproved close that names a file, `proved` for one with a hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Closed {
    pub reason: String,
    pub at: i64,
    pub proved: bool,
    pub file_bytes: Option<i64>,
}


pub struct Register {
    pub known: bool,
    pub used: i64,
    pub closes: Vec<Closed>,
    pub reads: usize,
    pub busy_reads: usize,
    pub tenants: Vec<String>,
}


fn locked<Value>(mutex: &Mutex<Value>) -> MutexGuard<'_, Value> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}


fn busy() -> StoreError {
    StoreError::Lease(alerts::error::StoreError::Busy)
}


fn written(_before: usize) -> Result<Vec<remote_shell::types::Row>, StoreError> {
    Ok(vec![Vec::new()])
}


fn session_row() -> Vec<Cell> {
    let mut row: Vec<Cell> = [SESSION, REQUESTER, "web01", "INC-1"].map(|text| Cell::Text(text.to_owned())).to_vec();
    row.push(Cell::Int(START as i64));
    row.extend(vec![Cell::Null; ROW_COLUMNS_AFTER_OPEN]);
    row
}


fn closed_of(params: &[Param]) -> Option<Closed> {
    match params {
        [Param::Text(_), Param::Int(at), Param::Text(reason), rest @ ..] => Some(Closed {
            reason: reason.clone(),
            at: *at,
            proved: rest.len() > 1,
            file_bytes: match rest {
                [Param::Int(bytes)] => Some(*bytes),
                _none_or_proved => None,
            },
        }),
        _other => None,
    }
}


/// The register: the session's row, the budget, then the closes, each answered by `answer`.
fn store_with(seen: &RegisterSeen, answer: CloseAnswer) -> SharedStore {
    let register = Arc::clone(seen);
    Arc::new(move |scope, statement: Statement| -> StoreFuture {
        let mut held = locked(&register);
        held.tenants.push(core_pg::scope::tenant_of(&scope).to_owned());
        let reply = if statement.sql.starts_with("UPDATE") {
            let before = held.closes.len();
            held.closes.extend(closed_of(&statement.params));
            answer(before)
        } else if statement.sql.contains("FILTER") {
            Ok(vec![vec![Cell::Int(held.used), Cell::Int(1)]])
        } else {
            held.reads += 1;
            if held.reads <= held.busy_reads {
                Err(busy())
            } else {
                Ok(if held.known { vec![session_row()] } else { Vec::new() })
            }
        };
        Box::pin(async move { reply })
    })
}


fn policy(idle: u64, longest: u64) -> Result<ValidatedPolicy, TestError> {
    let bounds = ShellPolicy {
        idle_timeout_seconds: idle,
        max_duration_seconds: longest,
        ..ShellPolicy::default()
    };
    Ok(validate_policy(&bounds, "bench")?)
}


fn engine_of(first: ValidatedPolicy) -> Result<Arc<ReloadEngine<ValidatedPolicy>>, TestError> {
    Ok(Arc::new(open_engine(
        Box::new(move || Ok(first.clone())),
        policy_state,
        Vec::new(),
        alerts::settings::module_audit(new_listener()),
        platform::traces::context_of(TENANT, "platform", std::path::Path::new("bench")),
    )?))
}


/// The other ends of a joined session: what the bridge task and the pump hold, played by the test.
pub struct Bench {
    dir: TempDir,
    table: Arc<CapTable>,
    register: RegisterSeen,
    parts: RecorderParts,
    clock: Arc<AtomicU64>,
    items: Option<Sender<QueuedItem>>,
    input: Receiver<ClientItem>,
    agent_end: oneshot::Receiver<CloseReason>,
    client_end: Option<oneshot::Sender<CloseReason>>,
    slot: Option<Arc<Reservation>>,
    pump: Option<PumpEnds>,
    session: Option<(Joined, SessionSide)>,
}


fn bench() -> Result<Bench, TestError> {
    crate::commands_site::anchor();
    let dir = tempfile::tempdir()?;
    fs::set_permissions(dir.path(), Permissions::from_mode(PRIVATE_DIR))?;
    let register = Arc::new(Mutex::new(Register {
        known: true,
        used: 0,
        closes: Vec::new(),
        reads: 0,
        busy_reads: 0,
        tenants: Vec::new(),
    }));
    let table = new_table(CapLimits::default());
    let clock = Arc::new(AtomicU64::new(START));
    let read = Arc::clone(&clock);
    let (agent, client) = session_sides();
    let AgentSide {
        items,
        input,
        agent_end,
        client_end,
    } = agent;
    let key = LiveKey {
        tenant: TENANT.to_owned(),
        subject: REQUESTER.to_owned(),
        session: SESSION.to_owned(),
    };
    let terms = SessionTerms {
        max_seconds: SIGNED,
        clock: Arc::new(move || read.load(Ordering::SeqCst)),
    };
    let slot = reserve(&table, key, terms, client)?;
    let joined = join(&table, TENANT, SESSION)?;
    let (pump, side) = terminal_channels();
    let parts = RecorderParts {
        policy: engine_of(policy(IDLE, LIVE_LONGEST)?)?,
        dir: Arc::new(open_recording_dir(dir.path())?),
        slots: RecorderSlots {
            held: Arc::new(Mutex::new(0)),
            cap: MAX_RECORDER_THREADS,
        },
        limits: Limits::default(),
        open: Arc::new(open_recording),
        store: store_with(&register, written),
        listener: new_listener(),
        append: platform::commands::append_record,
    };
    Ok(Bench {
        dir,
        table,
        register,
        parts,
        clock,
        items: Some(items),
        input,
        agent_end,
        client_end: Some(client_end),
        slot: Some(slot),
        pump: Some(pump),
        session: Some((joined, side)),
    })
}


fn started(bench: &mut Bench) -> Result<Recorded, TestError> {
    let (joined, side) = bench.session.take().ok_or("already started")?;
    Ok(tokio::spawn(record_session(bench.parts.clone(), joined, side)))
}


/// Works on a paused clock too: only real time and the scheduler are waited for.
async fn reached(condition: impl Fn() -> bool) -> TestResult {
    let mut met = condition();
    for _turn in 0..TURNS {
        if !met {
            std::thread::sleep(TURN);
            yield_now().await;
            met = condition();
        }
    }
    if met {
        Ok(())
    } else {
        Err("the condition was not reached".into())
    }
}


/// Moves the paused clock by one retry pause at a time, for as long as a condition is waited for: a blocking thread keeps it from moving by itself, and may begin to wait late.
async fn advanced_until(condition: impl Fn() -> bool) -> TestResult {
    for _step in 0..TURNS {
        if !condition() {
            advance(PAUSE).await;
            std::thread::sleep(TURN);
            yield_now().await;
        }
    }
    reached(condition).await
}


async fn finished(handle: Recorded) -> Result<Result<BridgeOutcome, RecordError>, TestError> {
    reached(|| handle.is_finished()).await?;
    Ok(handle.await?)
}


async fn outcome_of(handle: Recorded) -> Result<BridgeOutcome, TestError> {
    Ok(finished(handle).await??)
}


/// Nothing shows when the recorder's thread begins to wait for room: from here the clock goes on by itself, so that a wait begun after the last `advance` ends too.
async fn outcome_on_a_running_clock(handle: Recorded) -> Result<BridgeOutcome, TestError> {
    tokio::time::resume();
    outcome_of(handle).await
}


fn pump_of(bench: &mut Bench) -> Result<&mut PumpEnds, TestError> {
    Ok(bench.pump.as_mut().ok_or("no pump")?)
}


/// The pump's own order: its end first, then its halves.
fn pump_ends(bench: &mut Bench, end: PumpEnd) -> Result<oneshot::Receiver<CloseReason>, TestError> {
    let pump = bench.pump.take().ok_or("no pump")?;
    pump.pump_end.send(end).map_err(|_unheard| "the recorder is gone")?;
    Ok(pump.end)
}


/// The bridge's own order: the reason first, then the items are closed.
fn agent_side_ends(bench: &mut Bench, reason: CloseReason) -> TestResult {
    bench
        .client_end
        .take()
        .ok_or("already ended")?
        .send(reason)
        .map_err(|_unheard| "the recorder is gone")?;
    drop(bench.items.take());
    Ok(())
}


fn agent_data(text: &str) -> QueuedItem {
    QueuedItem {
        item: AgentItem::Data(Zeroizing::new(text.as_bytes().to_vec())),
        room: None,
    }
}


fn agent_ended() -> AgentItem {
    AgentItem::Ended {
        authenticated: true,
        frames: 0,
        bytes: 0,
        word: "agent_exit",
    }
}


fn client_data(text: &str) -> ClientItem {
    ClientItem::Data(Zeroizing::new(text.as_bytes().to_vec()))
}


fn text_of(item: Option<ClientItem>) -> String {
    match item {
        Some(ClientItem::Data(bytes)) => String::from_utf8_lossy(&bytes).into_owned(),
        Some(ClientItem::Resize { cols, rows }) => format!("resize {cols} {rows}"),
        None => "closed".to_owned(),
    }
}


fn recording_path(bench: &Bench) -> PathBuf {
    bench.dir.path().join(format!("{SESSION}.rec"))
}


fn recording_file(bench: &Bench) -> Result<PathBuf, TestError> {
    let entry = fs::read_dir(bench.dir.path())?.next().ok_or("no recording file")??;
    Ok(entry.path())
}


fn recording(bench: &Bench) -> Result<Recording, TestError> {
    Ok(read_recording(&mut File::open(recording_file(bench)?)?, &Limits::default())?)
}


fn words(kept: &Recording) -> Vec<(Direction, String)> {
    kept.frames
        .iter()
        .map(|frame| (frame.direction, String::from_utf8_lossy(&frame.bytes).into_owned()))
        .collect()
}


fn closes(bench: &Bench) -> Vec<Closed> {
    locked(&bench.register).closes.clone()
}


fn bare(reason: &str, file_bytes: Option<i64>) -> Closed {
    Closed {
        reason: reason.to_owned(),
        at: START as i64,
        proved: false,
        file_bytes,
    }
}


/// A disk under the test's hand: each write after the first `free` ones says it entered, then waits to be released.
struct Disk {
    kept: Arc<Mutex<Vec<u8>>>,
    free: usize,
    writes: usize,
    entered: GateSender<()>,
    release: GateReceiver<()>,
    fails: bool,
}


/// The test's side of a `Disk`.
struct DiskGate {
    kept: Arc<Mutex<Vec<u8>>>,
    entered: GateReceiver<()>,
    release: GateSender<()>,
}


impl Write for Disk {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.writes += 1;
        if self.writes > self.free {
            self.entered.send(()).map_err(|_gone| ErrorKind::BrokenPipe)?;
            self.release.recv_timeout(HANG_GUARD).map_err(|_never| ErrorKind::TimedOut)?;
        }
        if self.fails && self.writes > self.free {
            Err(ErrorKind::StorageFull.into())
        } else {
            locked(&self.kept).extend_from_slice(bytes);
            Ok(bytes.len())
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


/// Replaces the disk of a bench: the real recorder thread, writing to a `Disk`; its deadlines are longer than any gate is held.
fn gated_disk(bench: &mut Bench, free: usize, fails: bool) -> DiskGate {
    let (entered_sender, entered) = channel();
    let (release, release_receiver) = channel();
    let kept = Arc::new(Mutex::new(Vec::new()));
    let disk = Mutex::new(Some(Disk {
        kept: Arc::clone(&kept),
        free,
        writes: 0,
        entered: entered_sender,
        release: release_receiver,
        fails,
    }));
    let slots = bench.parts.slots.clone();
    bench.parts.open = Arc::new(move |_dir, reserved| {
        drop(reserved);
        let file = locked(&disk).take().ok_or(StartFault::NotOpen)?;
        let recorder = start_recorder(&slots, Box::new(file), Box::new(|| Ok(())), 1)?;
        Ok(remote_shell::bridge_model::RecordingEnd {
            send_deadline: HANG_GUARD,
            finish_deadline: HANG_GUARD,
            ..remote_shell::bridge::production_recording(recorder)
        })
    });
    DiskGate { kept, entered, release }
}


/// Waits until the disk holds a write back; its bytes are then in no file.
async fn blocked_write(gate: &DiskGate) -> TestResult {
    let entered = &gate.entered;
    let seen = AtomicUsize::new(0);
    reached(|| {
        let now = usize::from(entered.try_recv().is_ok());
        seen.fetch_add(now, Ordering::SeqCst) + now > 0
    })
    .await
}


fn holds(gate: &DiskGate, text: &str) -> bool {
    locked(&gate.kept).windows(text.len()).any(|part| part == text.as_bytes())
}


#[tokio::test]
async fn a_whole_session_is_recorded_forwarded_and_closed() -> TestResult {
    let mut bench = bench()?;
    let handle = started(&mut bench)?;
    let items = bench.items.clone().ok_or("no items")?;
    items
        .send(QueuedItem {
            item: AgentItem::Attached,
            room: None,
        })
        .await?;
    items.send(agent_data("prompt")).await?;
    let shown = tokio::time::timeout(HANG_GUARD, pump_of(&mut bench)?.output.recv())
        .await?
        .ok_or("no output")?;
    assert_eq!(shown.as_slice(), b"prompt");
    let (cols, rows) = (QUEUED as u16, ROOM as u16);
    pump_of(&mut bench)?.input.send(ClientItem::Resize { cols, rows }).await?;
    assert_eq!(text_of(bench.input.recv().await), format!("resize {cols} {rows}"));
    pump_of(&mut bench)?.input.send(client_data("exit")).await?;
    assert_eq!(text_of(bench.input.recv().await), "exit");
    items.send(agent_data("last words")).await?;
    items
        .send(QueuedItem {
            item: agent_ended(),
            room: None,
        })
        .await?;
    drop(items);
    agent_side_ends(&mut bench, CloseReason::AgentExit)?;
    let outcome = outcome_of(handle).await?;
    assert_eq!((outcome.reason, outcome.row), (CloseReason::AgentExit, RowClose::Closed { attempts: 1 }));
    let kept = recording(&bench)?;
    assert_eq!(
        words(&kept),
        [
            (Direction::Out, "prompt".to_owned()),
            (Direction::In, "exit".to_owned()),
            (Direction::Out, "last words".to_owned())
        ]
    );
    let header = &kept.header;
    assert_eq!(
        (
            header.session_id.as_str(),
            header.tenant.as_str(),
            header.requester.as_str(),
            header.asset.as_str(),
            header.ticket.as_str(),
            header.opened_at
        ),
        (SESSION, TENANT, REQUESTER, "web01", "INC-1", START as i64)
    );
    assert_eq!(kept.trailer.reason, "agent_exit");
    assert_eq!(Some(kept.final_hash), outcome.final_hash);
    assert_eq!(
        closes(&bench)
            .iter()
            .map(|close| (close.reason.as_str(), close.proved))
            .collect::<Vec<_>>(),
        [("agent_exit", true)]
    );
    assert!(locked(&bench.register).tenants.iter().all(|tenant| tenant == TENANT));
    let pump = pump_of(&mut bench)?;
    assert_eq!(pump.output.recv().await.ok_or("no last output")?.as_slice(), b"last words");
    assert!(pump.output.recv().await.is_none());
    assert_eq!(pump.end.try_recv()?, CloseReason::AgentExit);
    Ok(())
}


#[tokio::test]
async fn typed_bytes_are_recorded_before_they_reach_the_agent() -> TestResult {
    let mut bench = bench()?;
    let gate = gated_disk(&mut bench, 1, false);
    let handle = started(&mut bench)?;
    pump_of(&mut bench)?.input.send(client_data("typed-key")).await?;
    blocked_write(&gate).await?;
    assert!(!holds(&gate, "typed-key"));
    assert!(bench.input.try_recv().is_err());
    gate.release.send(())?;
    assert_eq!(text_of(bench.input.recv().await), "typed-key");
    assert!(holds(&gate, "typed-key"));
    drop(gate);
    pump_ends(&mut bench, PumpEnd::ClientClosed)?;
    outcome_of(handle).await?;
    Ok(())
}


#[tokio::test]
async fn agent_bytes_are_recorded_before_they_reach_the_client() -> TestResult {
    let mut bench = bench()?;
    let gate = gated_disk(&mut bench, 1, false);
    let handle = started(&mut bench)?;
    bench.items.as_ref().ok_or("no items")?.send(agent_data("printed-line")).await?;
    blocked_write(&gate).await?;
    assert!(!holds(&gate, "printed-line"));
    assert!(pump_of(&mut bench)?.output.try_recv().is_err());
    gate.release.send(())?;
    assert_eq!(pump_of(&mut bench)?.output.recv().await.ok_or("no output")?.as_slice(), b"printed-line");
    assert!(holds(&gate, "printed-line"));
    drop(gate);
    pump_ends(&mut bench, PumpEnd::ClientClosed)?;
    outcome_of(handle).await?;
    Ok(())
}


/// The room of an item comes back once it is recorded and forwarded, not when it is taken from the queue.
#[tokio::test]
async fn the_room_of_an_item_is_held_until_it_is_recorded_and_forwarded() -> TestResult {
    let mut bench = bench()?;
    let gate = gated_disk(&mut bench, 1, false);
    let room = Arc::new(Semaphore::new(ROOM));
    let handle = started(&mut bench)?;
    let permit = Arc::clone(&room).try_acquire_many_owned(ROOM as u32)?;
    let item = QueuedItem {
        room: Some(permit),
        ..agent_data("large")
    };
    bench.items.as_ref().ok_or("no items")?.send(item).await?;
    blocked_write(&gate).await?;
    assert_eq!(room.available_permits(), 0);
    gate.release.send(())?;
    reached(|| room.available_permits() == ROOM).await?;
    assert_eq!(pump_of(&mut bench)?.output.try_recv()?.as_slice(), b"large");
    drop(gate);
    pump_ends(&mut bench, PumpEnd::ClientClosed)?;
    outcome_of(handle).await?;
    Ok(())
}


#[tokio::test]
async fn the_recorder_and_the_abandon_timer_never_both_win() -> TestResult {
    let mut late = bench()?;
    let state = Arc::clone(&late.session.as_ref().ok_or("no session")?.0.state);
    assert!(close_unrecorded(&state).is_ok());
    let handle = started(&mut late)?;
    late.client_end
        .take()
        .ok_or("no end")?
        .send(CloseReason::Abandoned)
        .map_err(|_unheard| "not heard")?;
    assert!(matches!(finished(handle).await?, Err(RecordError::Closing)));
    assert_eq!(pump_of(&mut late)?.end.try_recv()?, CloseReason::Abandoned);
    assert!(locked(&late.register).tenants.is_empty());
    assert!(!recording_path(&late).exists() && recording_file(&late).is_err());
    assert!(late.agent_end.try_recv().is_err());

    let mut early = bench()?;
    let taken = Arc::clone(&early.session.as_ref().ok_or("no session")?.0.state);
    let recorder = started(&mut early)?;
    reached(|| taken.load(Ordering::SeqCst) == STATE_RECORDED).await?;
    assert_eq!(close_unrecorded(&taken), Err(STATE_RECORDED));
    pump_ends(&mut early, PumpEnd::ClientClosed)?;
    assert_eq!(outcome_of(recorder).await?.reason, CloseReason::UserClose);
    assert_eq!(closes(&early).len(), 1);
    Ok(())
}


/// The swap comes before the first wait: a register that never answers does not leave the row to the abandon timer.
#[tokio::test]
async fn the_row_is_the_recorders_before_the_register_is_read() -> TestResult {
    let mut bench = bench()?;
    bench.parts.store = Arc::new(|_scope, _statement| -> StoreFuture { Box::pin(pending()) });
    let state = Arc::clone(&bench.session.as_ref().ok_or("no session")?.0.state);
    let handle = started(&mut bench)?;
    yield_now().await;
    assert_eq!(close_unrecorded(&state), Err(STATE_RECORDED));
    handle.abort();
    Ok(())
}


#[tokio::test]
async fn each_session_end_closes_the_row_once_with_its_reason() -> TestResult {
    for (end, reason, word) in [
        (PumpEnd::ClientClosed, CloseReason::UserClose, "user_close"),
        (PumpEnd::Ended, CloseReason::ChannelDead, "channel_dead"),
        (PumpEnd::Dead, CloseReason::ChannelDead, "channel_dead"),
        (PumpEnd::SlowClient, CloseReason::ChannelDead, "channel_dead"),
        (PumpEnd::Stalled, CloseReason::ChannelDead, "channel_dead"),
        (PumpEnd::OverBudget, CloseReason::ChannelDead, "channel_dead"),
        (PumpEnd::BadFrame, CloseReason::ChannelDead, "channel_dead"),
        (PumpEnd::Broken, CloseReason::ChannelDead, "channel_dead"),
        (PumpEnd::Revoked, CloseReason::ChannelDead, "channel_dead"),
    ] {
        let mut bench = bench()?;
        let handle = started(&mut bench)?;
        let mut told = pump_ends(&mut bench, end)?;
        assert_eq!(outcome_of(handle).await?.reason, reason, "{end}");
        assert_eq!(bench.agent_end.try_recv()?, reason);
        assert_eq!(told.try_recv()?, reason);
        assert_eq!(
            closes(&bench)
                .iter()
                .map(|close| (close.reason.as_str(), close.proved))
                .collect::<Vec<_>>(),
            [(word, true)]
        );
        assert_eq!(recording(&bench)?.trailer.reason, word);
    }
    for (reason, word) in [
        (CloseReason::AgentExit, "agent_exit"),
        (CloseReason::UnauthenticatedEnd, "unauthenticated_end"),
        (CloseReason::FrameError, "frame_error"),
        (CloseReason::CountMismatch, "count_mismatch"),
        (CloseReason::ClaimFailed, "claim_failed"),
        (CloseReason::ChannelDead, "channel_dead"),
    ] {
        let mut bench = bench()?;
        let handle = started(&mut bench)?;
        agent_side_ends(&mut bench, reason)?;
        assert_eq!(outcome_of(handle).await?.reason, reason);
        assert_eq!(pump_of(&mut bench)?.end.try_recv()?, reason);
        assert_eq!(
            closes(&bench)
                .iter()
                .map(|close| (close.reason.as_str(), close.proved))
                .collect::<Vec<_>>(),
            [(word, true)]
        );
        assert_eq!(recording(&bench)?.trailer.reason, word);
    }
    Ok(())
}


/// Both ends of the session vanish with no word: that is `channel_dead`, never a wait without end.
#[tokio::test]
async fn a_side_gone_without_a_reason_is_channel_dead() -> TestResult {
    let mut silent = bench()?;
    let handle = started(&mut silent)?;
    drop(silent.client_end.take());
    drop(silent.items.take());
    assert_eq!(outcome_of(handle).await?.reason, CloseReason::ChannelDead);
    let mut gone = bench()?;
    let recorder = started(&mut gone)?;
    drop(gone.pump.take());
    assert_eq!(outcome_of(recorder).await?.reason, CloseReason::ChannelDead);
    let mut unheard = bench()?;
    let state = Arc::clone(&unheard.session.as_ref().ok_or("no session")?.0.state);
    assert!(close_unrecorded(&state).is_ok());
    let late = started(&mut unheard)?;
    drop(unheard.client_end.take());
    assert!(matches!(finished(late).await?, Err(RecordError::Closing)));
    assert_eq!(pump_of(&mut unheard)?.end.try_recv()?, CloseReason::ChannelDead);
    Ok(())
}


/// The disk holds the trailer back: the agent and the client are told already, and the row waits.
#[tokio::test]
async fn an_idle_session_stops_the_agent_before_the_disk_answers() -> TestResult {
    let mut bench = bench()?;
    let gate = gated_disk(&mut bench, 1, false);
    let handle = started(&mut bench)?;
    bench.clock.store(START + IDLE, Ordering::SeqCst);
    blocked_write(&gate).await?;
    assert_eq!(bench.agent_end.try_recv()?, CloseReason::IdleTimeout);
    let pump = pump_of(&mut bench)?;
    assert_eq!(pump.end.try_recv()?, CloseReason::IdleTimeout);
    assert!(matches!(pump.output.try_recv(), Err(mpsc::error::TryRecvError::Disconnected)));
    assert!(closes(&bench).is_empty() && !handle.is_finished());
    gate.release.send(())?;
    assert_eq!(outcome_of(handle).await?.reason, CloseReason::IdleTimeout);
    let expected = Closed {
        at: (START + IDLE) as i64,
        proved: true,
        ..bare("idle_timeout", None)
    };
    assert_eq!(closes(&bench), [expected]);
    Ok(())
}


/// The real pump, the real `session_step` and the recorder's own tick: a client that never stops is ended at the idle and at the signed maximum duration.
#[tokio::test(start_paused = true)]
async fn the_recorder_ends_a_client_that_floods_at_the_idle_and_at_the_signed_maximum() -> TestResult {
    const EMPTY_FRAMES: usize = 50;
    let empty = [frame_declaring(CONTINUATION, &[], 0)?.repeat(EMPTY_FRAMES), frame(PING + 1, &[])?].concat();
    for (first, every_second, seconds, reason) in [
        (frame_declaring(BINARY, &[], 0)?, empty, IDLE, CloseReason::IdleTimeout),
        (Vec::new(), frame(BINARY, &typed(1))?, SIGNED, CloseReason::MaxDuration),
    ] {
        let mut bench = bench()?;
        let mut socket = rig().await?;
        let (joined, _unused) = bench.session.take().ok_or("no session")?;
        let calls = Arc::new(AtomicU64::new(0));
        let (counted, wall) = (Arc::clone(&calls), Arc::clone(&bench.clock));
        let watched = Joined {
            clock: Arc::new(move || {
                counted.fetch_add(1, Ordering::SeqCst);
                wall.load(Ordering::SeqCst)
            }),
            ..joined
        };
        let handle = tokio::spawn(record_session(bench.parts.clone(), watched, socket.side));
        reached(|| calls.load(Ordering::SeqCst) > 0).await?;
        socket.link.write_all(&first).await?;
        for second in 1..seconds {
            socket.link.write_all(&every_second).await?;
            for _item in 0..QUEUED {
                drop(bench.input.try_recv());
            }
            let before = calls.load(Ordering::SeqCst);
            bench.clock.store(START + second, Ordering::SeqCst);
            advance(SECOND).await;
            reached(|| calls.load(Ordering::SeqCst) > before).await?;
            assert!(!handle.is_finished() && bench.agent_end.try_recv().is_err(), "{reason:?} at {second}");
        }
        bench.clock.store(START + seconds, Ordering::SeqCst);
        advance(SECOND).await;
        assert_eq!(outcome_of(handle).await?.reason, reason);
        assert_eq!(bench.agent_end.try_recv()?, reason);
        assert!(socket.done.try_recv().is_err() || reason == CloseReason::MaxDuration);
        drop(socket.link);
        assert_eq!(tokio::time::timeout(HANG_GUARD, socket.done).await??.0, PumpEnd::Ended);
    }
    Ok(())
}


#[test]
fn the_smaller_of_the_live_and_the_signed_maximum_bounds_a_session() -> TestResult {
    for (live, signed, kept) in [(LIVE_LONGEST, SIGNED, SIGNED), (SIGNED, LIVE_LONGEST, SIGNED), (SIGNED, SIGNED, SIGNED)] {
        let first = policy(IDLE, live)?;
        let bounded = session_policy(&first, signed)?;
        assert_eq!(policy_of(&bounded).max_duration_seconds, kept);
        assert_eq!(policy_of(&bounded).idle_timeout_seconds, IDLE);
        assert_eq!(policy_of(&bounded).mfa_max_age_seconds, policy_of(&first).mfa_max_age_seconds);
    }
    assert!(session_policy(&policy(IDLE, LIVE_LONGEST)?, 0).is_err());
    Ok(())
}


/// A session signed for no time at all is refused before the swap: the bridge still owns its row.
#[tokio::test]
async fn a_session_with_no_valid_bounds_is_left_to_the_bridge() -> TestResult {
    let mut bench = bench()?;
    let (joined, side) = bench.session.take().ok_or("no session")?;
    let state = Arc::clone(&joined.state);
    let nothing = Joined { max_seconds: 0, ..joined };
    let refused = record_session(bench.parts.clone(), nothing, side).await;
    assert!(matches!(refused, Err(RecordError::Policy(_))));
    assert!(close_unrecorded(&state).is_ok());
    assert!(bench.agent_end.try_recv().is_err());
    assert!(locked(&bench.register).tenants.is_empty());
    Ok(())
}


/// The policy is replaced while the register is asked for the row: the session keeps the one of its join.
#[tokio::test]
async fn the_policy_and_limits_are_one_snapshot() -> TestResult {
    let mut bench = bench()?;
    let (asked, gate) = (Arc::new(Semaphore::new(0)), Arc::new(Semaphore::new(0)));
    let (seen, held, inner) = (Arc::clone(&asked), Arc::clone(&gate), Arc::clone(&bench.parts.store));
    let limits_seen = Arc::new(Mutex::new(Vec::new()));
    let limits_kept = Arc::clone(&limits_seen);
    bench.parts.store = Arc::new(move |scope, statement| -> StoreFuture {
        if statement.sql.contains("FILTER") {
            locked(&limits_kept).extend(statement.params.first().cloned());
        }
        seen.add_permits(1);
        let (opened, answer) = (Arc::clone(&held), inner(scope, statement));
        Box::pin(async move {
            let _opened = opened.acquire().await.map_err(|_closed| busy())?;
            answer.await
        })
    });
    let small = Limits {
        max_recording_bytes: DEFAULT_MAX_RECORDING_BYTES / HALF,
        ..Limits::default()
    };
    bench.parts.limits = small;
    let handle = started(&mut bench)?;
    let _asked = asked.acquire().await?;
    bench.parts.policy.current.store(Arc::new(policy(1, 1)?));
    gate.add_permits(1);
    bench.clock.store(START + IDLE - 1, Ordering::SeqCst);
    pump_of(&mut bench)?.input.send(client_data("kept")).await?;
    assert_eq!(text_of(bench.input.recv().await), "kept");
    assert_eq!(*locked(&limits_seen), [Param::Int(i64::try_from(small.max_recording_bytes)?)]);
    pump_ends(&mut bench, PumpEnd::ClientClosed)?;
    assert_eq!(outcome_of(handle).await?.reason, CloseReason::UserClose);
    Ok(())
}


/// Every start that is refused tells both sides and closes the row bare; the client gets the fixed reason only.
#[tokio::test]
async fn a_budget_full_or_busy_slot_tells_the_client_and_closes_the_row() -> TestResult {
    let refusals: [(Refuse, &str); REFUSED_STARTS] = [
        (
            |bench| locked(&bench.register).used = RECORDING_BUDGET_BYTES_PER_TENANT as i64 + 1,
            "recording budget full",
        ),
        (|bench| bench.parts.slots.cap = 0, "recorder"),
        (|bench| locked(&bench.register).known = false, "no open row"),
        (
            |bench| {
                let known = fs::write(recording_path(bench), OLD_FILE);
                assert!(known.is_ok());
            },
            "already has a recording file",
        ),
    ];
    for (refuse, cause) in refusals {
        let mut bench = bench()?;
        refuse(&mut bench);
        let handle = started(&mut bench)?;
        let outcome = outcome_of(handle).await?;
        assert_eq!(outcome.reason, CloseReason::RecordingFailed, "{cause}");
        assert!(outcome.start_refusal.is_some_and(|text| text.contains(cause)), "{cause}");
        assert_eq!(bench.agent_end.try_recv()?, CloseReason::RecordingFailed);
        let pump = pump_of(&mut bench)?;
        assert_eq!(pump.end.try_recv()?, CloseReason::RecordingFailed);
        assert!(pump.output.recv().await.is_none());
        assert_eq!(closes(&bench), [bare("recording_failed", None)], "{cause}");
        assert_eq!(*locked(&bench.parts.slots.held), 0);
    }
    Ok(())
}


/// The audit log is not open: one error names the session and the action, and the session goes on.
#[test]
fn a_failed_audit_append_is_one_error() -> TestResult {
    let (_guard, buffer) = capture();
    let bench = bench()?;
    audit_session(&bench.parts, REQUESTER, "shell.recording_refused", SESSION);
    let log = logged(&buffer);
    assert_eq!(log.matches("terminal_audit_failed").count(), 1);
    assert!(log.contains("ERROR") && log.contains("shell.recording_refused") && log.contains(SESSION));
    Ok(())
}


/// A second recorder for the same session id finds the first one's file: its bytes and its date stay.
#[tokio::test]
async fn an_existing_recording_is_never_rewritten() -> TestResult {
    let mut bench = bench()?;
    let path = recording_path(&bench);
    fs::write(&path, OLD_FILE)?;
    let long_ago = UNIX_EPOCH + SECOND;
    File::options().write(true).open(&path)?.set_modified(long_ago)?;
    let handle = started(&mut bench)?;
    assert_eq!(outcome_of(handle).await?.reason, CloseReason::RecordingFailed);
    assert_eq!(fs::read(&path)?, OLD_FILE);
    assert_eq!(fs::metadata(&path)?.modified()?, long_ago);
    Ok(())
}


/// On the paused clock: three busy answers, then the row; and a pool that never frees is left after forty tries.
#[tokio::test(start_paused = true)]
async fn a_busy_register_is_asked_again_within_its_limit() -> TestResult {
    const BUSY_ANSWERS: usize = 3;
    let mut freed = bench()?;
    locked(&freed.register).busy_reads = BUSY_ANSWERS;
    let begun = Instant::now();
    let handle = started(&mut freed)?;
    let register = Arc::clone(&freed.register);
    advanced_until(|| locked(&register).reads > BUSY_ANSWERS).await?;
    assert_eq!(locked(&register).reads, BUSY_ANSWERS + 1);
    assert!(begun.elapsed() >= PAUSE * BUSY_ANSWERS as u32);
    pump_ends(&mut freed, PumpEnd::ClientClosed)?;
    assert_eq!(outcome_of(handle).await?.reason, CloseReason::UserClose);

    let mut full = bench()?;
    locked(&full.register).busy_reads = usize::MAX;
    let refused_from = Instant::now();
    let refused = started(&mut full)?;
    let agent_end = tokio::time::timeout(HANG_GUARD, &mut full.agent_end).await??;
    assert_eq!(agent_end, CloseReason::RecordingFailed);
    let spent = refused_from.elapsed();
    assert!(spent >= PAUSE * (RETRIES as u32 - 1) && spent < PAUSE * (RETRIES as u32 + 1), "{spent:?}");
    outcome_of(refused).await?;
    assert_eq!(locked(&full.register).reads, RETRIES);
    Ok(())
}


/// A register that takes the question and never answers is left after 20 s, and the close of the row has its own 20 s, once for the three outer tries.
#[tokio::test(start_paused = true)]
async fn a_silent_register_is_left_at_one_limit_for_the_reserve_and_one_for_the_close() -> TestResult {
    let mut bench = bench()?;
    let asked = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&asked);
    bench.parts.store = Arc::new(move |_scope, _statement| -> StoreFuture {
        seen.fetch_add(1, Ordering::SeqCst);
        Box::pin(pending())
    });
    let begun = Instant::now();
    let handle = started(&mut bench)?;
    assert_eq!(
        tokio::time::timeout(ROW_LIMIT + SECOND, &mut bench.agent_end).await??,
        CloseReason::RecordingFailed
    );
    assert!(begun.elapsed() >= ROW_LIMIT);
    reached(|| asked.load(Ordering::SeqCst) > 1).await?;
    advance(ROW_LIMIT - SECOND).await;
    assert!(!handle.is_finished());
    advance(SECOND + SECOND).await;
    let outcome = outcome_of(handle).await?;
    assert_eq!(outcome.row, RowClose::Unrecorded);
    assert!(begun.elapsed() < ROW_LIMIT + ROW_LIMIT + SECOND + SECOND + SECOND);
    Ok(())
}


/// A peer that listens and makes no room is given 10 s, neither less nor more.
#[tokio::test(start_paused = true)]
async fn a_send_waits_ten_seconds_for_room() -> TestResult {
    let (peer, _listening) = mpsc::channel(1);
    peer.try_send("first")?;
    let begun = Instant::now();
    assert!(send_in_time(&peer, "second").await.is_err());
    let waited = begun.elapsed();
    assert!(waited >= FORWARD_LIMIT && waited <= FORWARD_LIMIT + TURN, "{waited:?}");
    Ok(())
}


/// The agent's side takes 32 items and no more: the 33rd key waits 10 s, then the session ends.
#[tokio::test(start_paused = true)]
async fn a_failed_agent_or_client_send_is_bounded() -> TestResult {
    for towards_agent in [true, false] {
        let mut bench = bench()?;
        let handle = started(&mut bench)?;
        let to_agent = pump_of(&mut bench)?.input.clone();
        let items = bench.items.clone().ok_or("no items")?;
        for _item in 0..=QUEUED {
            if towards_agent {
                to_agent.send(client_data("k")).await?;
            } else {
                items.send(agent_data("k")).await?;
            }
        }
        let (input, output) = (&bench.input, &bench.pump.as_ref().ok_or("no pump")?.output);
        reached(|| if towards_agent { input.len() == QUEUED } else { output.len() == QUEUED }).await?;
        reached(|| {
            if towards_agent {
                to_agent.capacity() == QUEUED
            } else {
                items.capacity() == items.max_capacity()
            }
        })
        .await?;
        std::thread::sleep(TURN * QUEUED as u32);
        advance(FORWARD_LIMIT - SECOND).await;
        for _turn in 0..QUEUED {
            std::thread::sleep(TURN);
            yield_now().await;
        }
        assert!(bench.agent_end.try_recv().is_err(), "towards the agent: {towards_agent}");
        advance(SECOND + TURN).await;
        assert_eq!(outcome_on_a_running_clock(handle).await?.reason, CloseReason::ChannelDead);
        assert_eq!(recording_words(&bench)?, QUEUED + 1);
        tokio::time::pause();
    }
    Ok(())
}


fn recording_words(bench: &Bench) -> Result<usize, TestError> {
    Ok(recording(bench)?.frames.len())
}


/// The bridge stopped reading because the session is over: the key typed then is recorded, and the reason is the bridge's, never `channel_dead`.
#[tokio::test]
async fn a_send_the_agent_side_refuses_leaves_the_reason_to_the_bridge() -> TestResult {
    let mut bench = bench()?;
    let gate = gated_disk(&mut bench, 1, false);
    let handle = started(&mut bench)?;
    pump_of(&mut bench)?.input.send(client_data("late")).await?;
    blocked_write(&gate).await?;
    bench.input.close();
    gate.release.send(())?;
    gate.release.send(())?;
    agent_side_ends(&mut bench, CloseReason::AgentExit)?;
    assert_eq!(outcome_of(handle).await?.reason, CloseReason::AgentExit);
    assert!(holds(&gate, "late"));
    Ok(())
}


/// A session clock whose first reading panics on the recorder's thread, with a payload no log and no row may show.
fn breaks_its_clock(bench: &mut Bench, after: u64) -> TestResult {
    let (joined, side) = bench.session.take().ok_or("no session")?;
    let calls = AtomicU64::new(0);
    let broken = Joined {
        clock: Arc::new(move || {
            if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                resume_unwind(Box::new(MARKER));
            }
            after
        }),
        ..joined
    };
    bench.session = Some((broken, side));
    Ok(())
}


/// An open that panics is a refusal both sides hear; a recorder that panics after a refused start, once the file exists, or on a clock stepped back is lost, and the row closes all the same.
#[tokio::test]
async fn a_panicked_recorder_closes_the_row_with_fixed_text() -> TestResult {
    let mut unopened = bench()?;
    unopened.parts.open = Arc::new(|_dir, _reserved| resume_unwind(Box::new(MARKER)));
    let refused_run = started(&mut unopened)?;
    let outcome = outcome_of(refused_run).await?;
    assert_eq!(outcome.reason, CloseReason::RecordingFailed);
    assert!(!format!("{outcome:?}").contains(MARKER));
    assert_eq!(closes(&unopened), [bare("recording_failed", None)]);
    assert_eq!(unopened.agent_end.try_recv()?, CloseReason::RecordingFailed);
    let told_pump = pump_of(&mut unopened)?;
    assert!(told_pump.output.recv().await.is_none());
    assert_eq!(told_pump.end.try_recv()?, CloseReason::RecordingFailed);

    for (refused, clock_after) in [(true, START), (false, START), (false, START - 1)] {
        let (_guard, buffer) = capture();
        let mut bench = bench()?;
        if refused {
            bench.parts.open = Arc::new(|_dir, _reserved| Err(StartFault::NotOpen));
        }
        breaks_its_clock(&mut bench, clock_after)?;
        let handle = started(&mut bench)?;
        assert!(matches!(finished(handle).await?, Err(RecordError::Lost)));
        let bytes = (!refused).then_some(DEFAULT_MAX_RECORDING_BYTES as i64);
        assert_eq!(closes(&bench), [bare("recording_failed", bytes)]);
        let told = refused.then_some(CloseReason::RecordingFailed);
        assert_eq!(bench.agent_end.await.ok(), told);
        let mut pump = bench.pump.take().ok_or("no pump")?;
        assert!(pump.output.recv().await.is_none());
        assert_eq!(pump.end.try_recv().ok(), told);
        let log = logged(&buffer);
        assert!(log.contains(RECORDER_LOST) && log.contains(SESSION) && !log.contains(MARKER), "{log}");
        assert!(!log.contains("terminal_row_left_open"));
    }
    assert_eq!(RecordError::Lost.to_string(), RECORDER_LOST);
    Ok(())
}


/// The row of a lost thread that nobody can close is named once, and the tries stop.
#[tokio::test(start_paused = true)]
async fn a_lost_row_that_stays_open_is_named_and_audited() -> TestResult {
    let (_guard, buffer) = capture();
    let mut bench = bench()?;
    breaks_its_clock(&mut bench, START)?;
    bench.parts.store = store_with(&bench.register, |_before| Err(busy()));
    drop(bench.slot.take());
    let handle = started(&mut bench)?;
    let register = Arc::clone(&bench.register);
    reached(|| locked(&register).closes.len() == 1).await?;
    assert_eq!(live_count(&bench.table), 1);
    assert!(matches!(tokio::time::timeout(ROW_LIMIT, handle).await??, Err(RecordError::Lost)));
    assert_eq!(live_count(&bench.table), 0);
    assert_eq!(closes(&bench).len(), RETRIES);
    let log = logged(&buffer);
    let lines: Vec<&str> = log.lines().filter(|line| line.contains("terminal_row_left_open")).collect();
    assert!(lines.len() == 1 && lines.iter().all(|line| line.contains("ERROR") && line.contains(SESSION)));
    assert!(log.contains("shell.close_unrecorded"));
    Ok(())
}


/// The recorder keeps its place in the caps until its row is closed, whoever else is gone.
#[tokio::test]
async fn the_slot_is_held_until_the_recorder_returns() -> TestResult {
    let mut bench = bench()?;
    let gate = gated_disk(&mut bench, 1, false);
    let handle = started(&mut bench)?;
    pump_of(&mut bench)?.input.send(client_data("held")).await?;
    blocked_write(&gate).await?;
    drop(bench.slot.take());
    handle.abort();
    reached(|| handle.is_finished()).await?;
    assert_eq!(live_count(&bench.table), 1);
    pump_ends(&mut bench, PumpEnd::ClientClosed)?;
    drop(gate);
    let (table, register) = (Arc::clone(&bench.table), Arc::clone(&bench.register));
    reached(|| live_count(&table) == 0).await?;
    assert_eq!(locked(&register).closes.len(), 1);
    Ok(())
}


/// A frozen disk: the creation of the file has begun and does not return before the test lets go of `release`.
struct FrozenOpen {
    entered: GateReceiver<()>,
    release: Option<GateSender<()>>,
    returned: Arc<AtomicBool>,
    made: Arc<AtomicBool>,
}


/// Puts the bench's own open behind a gate; it runs once the gate is dropped, as `openat` does once the disk is back.
fn frozen_open(bench: &mut Bench) -> FrozenOpen {
    let (entered_sender, entered) = channel();
    let (release, held) = channel::<()>();
    let gate = Mutex::new(held);
    let (returned, made) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    let (returns, makes, inner) = (Arc::clone(&returned), Arc::clone(&made), Arc::clone(&bench.parts.open));
    bench.parts.open = Arc::new(move |dir, reserved| {
        entered_sender.send(()).map_err(|_gone| StartFault::NotOpen)?;
        let thawed = locked(&gate).recv_timeout(HANG_GUARD).is_err();
        let opened = inner(dir, reserved);
        makes.store(thawed && opened.is_ok(), Ordering::SeqCst);
        returns.store(true, Ordering::SeqCst);
        opened
    });
    FrozenOpen {
        entered,
        release: Some(release),
        returned,
        made,
    }
}


async fn open_blocked(frozen: &FrozenOpen) -> TestResult {
    let entered = &frozen.entered;
    let seen = AtomicBool::new(false);
    reached(|| seen.fetch_or(entered.try_recv().is_ok(), Ordering::SeqCst) || seen.load(Ordering::SeqCst)).await
}


/// Real time for the recorder's thread to act on the paused clock, were it to act too early.
async fn a_few_turns() {
    for _turn in 0..QUEUED {
        std::thread::sleep(TURN);
        yield_now().await;
    }
}


fn slots_held(bench: &Bench) -> usize {
    *locked(&bench.parts.slots.held)
}


/// The disk comes back: the open returns, and its thread gives back the session's place last.
async fn thawed(bench: &Bench, frozen: &mut FrozenOpen) -> TestResult {
    drop(frozen.release.take());
    reached(|| frozen.returned.load(Ordering::SeqCst)).await?;
    reached(|| live_count(&bench.table) == 0 && slots_held(bench) == 0).await
}


/// The disk is frozen at the join: 5 s later, not before, both sides hear why and the row is closed bare, all with the open still blocked. What was typed meanwhile goes nowhere.
#[tokio::test(start_paused = true)]
async fn an_open_that_never_returns_ends_the_session_at_its_deadline() -> TestResult {
    let mut bench = bench()?;
    let mut frozen = frozen_open(&mut bench);
    let handle = started(&mut bench)?;
    pump_of(&mut bench)?.input.send(client_data("blind")).await?;
    open_blocked(&frozen).await?;
    advance(DISK_LIMIT - TURN).await;
    a_few_turns().await;
    assert!(bench.agent_end.try_recv().is_err() && pump_of(&mut bench)?.end.try_recv().is_err());
    assert!(closes(&bench).is_empty() && !handle.is_finished());
    advance(TURN + TURN).await;
    let outcome = outcome_of(handle).await?;
    assert_eq!(
        (outcome.reason, outcome.row),
        (CloseReason::RecordingFailed, RowClose::Closed { attempts: 1 })
    );
    assert!(outcome.start_refusal.is_some_and(|text| text.contains("TimedOut")));
    assert_eq!(bench.agent_end.try_recv()?, CloseReason::RecordingFailed);
    assert_eq!(pump_of(&mut bench)?.end.try_recv()?, CloseReason::RecordingFailed);
    assert_eq!(closes(&bench), [bare("recording_failed", None)]);
    assert!(bench.input.try_recv().is_err());
    assert!(!frozen.returned.load(Ordering::SeqCst));
    drop(bench.slot.take());
    thawed(&bench, &mut frozen).await?;
    assert_eq!(closes(&bench).len(), 1);
    Ok(())
}


/// The production open succeeds once the disk is back, with nobody left to record: its empty file goes.
#[tokio::test(start_paused = true)]
async fn a_file_made_too_late_is_removed() -> TestResult {
    let site = shell_site().await?;
    let mut bench = bench()?;
    on_production_parts(&mut bench, &site, true)?;
    let mut frozen = frozen_open(&mut bench);
    let handle = started(&mut bench)?;
    open_blocked(&frozen).await?;
    advance(DISK_LIMIT + TURN).await;
    assert_eq!(outcome_of(handle).await?.reason, CloseReason::RecordingFailed);
    drop(bench.slot.take());
    thawed(&bench, &mut frozen).await?;
    assert!(frozen.made.load(Ordering::SeqCst));
    assert_eq!(fs::read_dir(site.dir.path().join("recordings"))?.count(), 0);
    Ok(())
}


/// The late file goes first, the place last: a thread held at the table's lock has already removed the file.
#[tokio::test(start_paused = true)]
async fn the_place_is_given_back_after_the_late_file_is_gone() -> TestResult {
    let site = shell_site().await?;
    let mut bench = bench()?;
    on_production_parts(&mut bench, &site, true)?;
    let mut frozen = frozen_open(&mut bench);
    let handle = started(&mut bench)?;
    open_blocked(&frozen).await?;
    advance(DISK_LIMIT + TURN).await;
    outcome_of(handle).await?;
    drop(bench.slot.take());
    let table = locked(&bench.table.live);
    drop(frozen.release.take());
    let directory = site.dir.path().join("recordings");
    let gone = (0..TURNS).any(|_turn| {
        std::thread::sleep(TURN);
        frozen.returned.load(Ordering::SeqCst) && fs::read_dir(&directory).is_ok_and(|found| found.count() == 0)
    });
    assert!(gone && table.entries.len() == 1);
    Ok(())
}


/// The late answer is that the file exists: it belongs to an earlier recording and keeps its bytes and its date.
#[tokio::test(start_paused = true)]
async fn an_earlier_recording_survives_a_late_refusal() -> TestResult {
    let mut bench = bench()?;
    let path = recording_path(&bench);
    fs::write(&path, OLD_FILE)?;
    let long_ago = UNIX_EPOCH + SECOND;
    File::options().write(true).open(&path)?.set_modified(long_ago)?;
    let mut frozen = frozen_open(&mut bench);
    let handle = started(&mut bench)?;
    open_blocked(&frozen).await?;
    advance(DISK_LIMIT + TURN).await;
    assert_eq!(outcome_of(handle).await?.reason, CloseReason::RecordingFailed);
    drop(bench.slot.take());
    thawed(&bench, &mut frozen).await?;
    assert!(!frozen.made.load(Ordering::SeqCst));
    assert_eq!(fs::read(&path)?, OLD_FILE);
    assert_eq!(fs::metadata(&path)?.modified()?, long_ago);
    Ok(())
}


/// The session is over and told, its bridge gone: the blocked thread alone keeps the place in the caps and the recorder slot.
#[tokio::test(start_paused = true)]
async fn a_blocked_open_keeps_its_place_in_the_caps() -> TestResult {
    let mut bench = bench()?;
    let mut frozen = frozen_open(&mut bench);
    let handle = started(&mut bench)?;
    open_blocked(&frozen).await?;
    drop(bench.slot.take());
    advance(DISK_LIMIT + TURN).await;
    outcome_of(handle).await?;
    assert_eq!((live_count(&bench.table), slots_held(&bench)), (1, 1));
    thawed(&bench, &mut frozen).await
}


/// Whoever ran `record_session` is gone while the disk is frozen: the recorder still ends the session and closes the row.
#[tokio::test(start_paused = true)]
async fn a_recorder_left_alone_with_a_blocked_open_still_closes_the_row() -> TestResult {
    let mut bench = bench()?;
    let mut frozen = frozen_open(&mut bench);
    let handle = started(&mut bench)?;
    open_blocked(&frozen).await?;
    handle.abort();
    reached(|| handle.is_finished()).await?;
    advance(DISK_LIMIT + TURN).await;
    let register = Arc::clone(&bench.register);
    reached(|| !locked(&register).closes.is_empty()).await?;
    assert_eq!(closes(&bench), [bare("recording_failed", None)]);
    assert_eq!(bench.agent_end.try_recv()?, CloseReason::RecordingFailed);
    drop(bench.slot.take());
    thawed(&bench, &mut frozen).await
}


/// An answer already there when the deadline passes is used, one that is not is a refusal, and nobody can answer after the last look.
#[tokio::test(start_paused = true)]
async fn an_answer_sent_as_the_deadline_passes_is_used() -> TestResult {
    let bench = bench()?;
    let scope = core_pg::scope::tenant_scope(TENANT)?;
    let (_header, slot) = reserve_once(&bench.parts, &scope, SESSION).await?;
    let recording = open_recording(&bench.parts.dir, slot)?;
    let (sender, mut opened) = oneshot::channel();
    assert!(sender.send(Ok(recording)).is_ok());
    let used = last_look(&mut opened)?;
    let (again, expired) = oneshot::channel();
    assert!(again.send(Ok(used)).is_ok());
    assert!(opened_in_time(expired, Instant::now(), SESSION).await.is_ok());

    let (late, mut unanswered) = oneshot::channel();
    assert!(matches!(
        last_look(&mut unanswered),
        Err(StartFault::Files(FilesError::Create(ErrorKind::TimedOut)))
    ));
    assert!(late.send(Err(StartFault::NotOpen)).is_err());
    let (_silent, waited) = oneshot::channel();
    let begun = Instant::now();
    let refused = opened_in_time(waited, begun + DISK_LIMIT, SESSION).await;
    assert!(matches!(refused, Err(StartFault::Files(FilesError::Create(ErrorKind::TimedOut)))));
    assert!(begun.elapsed() >= DISK_LIMIT);
    Ok(())
}


/// The open's thread panicked: one error with the fixed text and the session, and never the words of the panic.
#[tokio::test]
async fn a_panicked_open_is_one_error_with_fixed_text() -> TestResult {
    let (_guard, buffer) = capture();
    let mut bench = bench()?;
    bench.parts.open = Arc::new(|_dir, _reserved| resume_unwind(Box::new(MARKER)));
    let scope = core_pg::scope::tenant_scope(TENANT)?;
    let (_header, slot) = reserve_once(&bench.parts, &scope, SESSION).await?;
    let place = bench.slot.take().ok_or("no slot")?;
    let opened = open_apart(&bench.parts, slot, SESSION, place);
    let refused = opened_in_time(opened, Instant::now() + HANG_GUARD, SESSION).await;
    assert!(matches!(refused, Err(StartFault::Files(FilesError::Create(ErrorKind::Other)))));
    let log = logged(&buffer);
    assert_eq!(log.matches("terminal_recorder_lost").count(), 1, "{log}");
    assert!(
        log.contains("ERROR") && log.contains(RECORDER_LOST) && log.contains(SESSION) && !log.contains(MARKER),
        "{log}"
    );
    reached(|| slots_held(&bench) == 0).await
}


#[tokio::test]
async fn a_disk_that_fails_ends_the_session_and_forwards_nothing() -> TestResult {
    let mut bench = bench()?;
    let gate = gated_disk(&mut bench, 1, true);
    let handle = started(&mut bench)?;
    pump_of(&mut bench)?.input.send(client_data("lost-key")).await?;
    blocked_write(&gate).await?;
    gate.release.send(())?;
    let outcome = outcome_of(handle).await?;
    assert_eq!(outcome.reason, CloseReason::RecordingFailed);
    assert!(bench.input.try_recv().is_err());
    assert_eq!(bench.agent_end.try_recv()?, CloseReason::RecordingFailed);
    assert_eq!(pump_of(&mut bench)?.end.try_recv()?, CloseReason::RecordingFailed);
    assert_eq!(
        closes(&bench)
            .iter()
            .map(|close| (close.proved, close.file_bytes.is_some()))
            .collect::<Vec<_>>(),
        [(false, true)]
    );
    Ok(())
}


/// A `Source` with everything ready at once, and the queue towards the agent.
struct Ready {
    source: Source,
    items: Sender<QueuedItem>,
    input: Sender<ClientItem>,
    pump_end: Option<oneshot::Sender<PumpEnd>>,
    client_end: Option<oneshot::Sender<CloseReason>>,
    to_agent: Sender<ClientItem>,
    from_client: Receiver<ClientItem>,
}


fn ready() -> Ready {
    let (items_sender, items) = mpsc::channel(QUEUED);
    let (input_sender, input) = mpsc::channel(QUEUED);
    let (to_agent, from_client) = mpsc::channel(1);
    let (pump_end_sender, pump_end) = oneshot::channel();
    let (client_end_sender, client_end) = oneshot::channel();
    Ready {
        source: Source {
            items,
            input,
            pump_end,
            client_end,
            ticker: interval(SECOND),
            room: None,
        },
        items: items_sender,
        input: input_sender,
        pump_end: Some(pump_end_sender),
        client_end: Some(client_end_sender),
        to_agent,
        from_client,
    }
}


/// The pump's end, then the due tick, then what the agent still had queued, then its end with the bridge's reason.
#[tokio::test(start_paused = true)]
async fn the_pump_end_wins_then_the_tick_then_the_queued_output_then_the_agents_end() -> TestResult {
    let mut all = ready();
    all.items.send(agent_data("queued")).await?;
    drop(all.items);
    assert!(all.client_end.take().ok_or("no end")?.send(CloseReason::AgentExit).is_ok());
    assert!(matches!(next_event(&mut all.source, &all.to_agent).await, BridgeEvent::Tick));
    assert!(matches!(next_event(&mut all.source, &all.to_agent).await, BridgeEvent::AgentData(bytes) if bytes == b"queued"));
    assert!(matches!(
        next_event(&mut all.source, &all.to_agent).await,
        BridgeEvent::AgentEnded(CloseReason::AgentExit)
    ));
    let mut both = ready();
    drop(both.items);
    assert!(both.client_end.take().ok_or("no end")?.send(CloseReason::ChannelDead).is_ok());
    assert!(both.pump_end.take().ok_or("no end")?.send(PumpEnd::ClientClosed).is_ok());
    assert!(matches!(next_event(&mut both.source, &both.to_agent).await, BridgeEvent::BrowserClose));
    Ok(())
}


/// Both sides always have something ready: neither is starved, and the tick is still read.
#[tokio::test(start_paused = true)]
async fn a_flood_of_one_side_starves_neither_the_other_nor_the_tick() -> TestResult {
    let mut flood = ready();
    let (mut out, mut typed_in, mut ticks) = (0, 0, 0);
    for turn in 0..ROOM + ROOM {
        flood
            .items
            .try_send(agent_data("out"))
            .or_else(|full| if flood.items.is_closed() { Err(full) } else { Ok(()) })?;
        flood
            .input
            .try_send(client_data("in"))
            .or_else(|full| if flood.input.is_closed() { Err(full) } else { Ok(()) })?;
        if turn == ROOM {
            advance(SECOND).await;
        }
        match next_event(&mut flood.source, &flood.to_agent).await {
            BridgeEvent::AgentData(_) => out += 1,
            BridgeEvent::BrowserInput(_) => typed_in += 1,
            BridgeEvent::Tick => ticks += 1,
            other => Err(format!("unexpected {other:?}"))?,
        }
    }
    assert!(out > 0 && typed_in > 0, "{out} {typed_in}");
    assert_eq!(ticks, TICKS_READ);
    Ok(())
}


/// Once the bridge stops listening, what the client still types waits unread, and the bridge's reason is heard.
#[tokio::test(start_paused = true)]
async fn no_input_is_taken_once_the_session_is_over() -> TestResult {
    let mut over = ready();
    over.from_client.close();
    over.input.send(client_data("late")).await?;
    assert!(matches!(next_event(&mut over.source, &over.to_agent).await, BridgeEvent::Tick));
    assert!(matches!(next_event(&mut over.source, &over.to_agent).await, BridgeEvent::Tick));
    assert_eq!(over.source.input.len(), 1);
    drop(over.items);
    assert!(over.client_end.take().ok_or("no end")?.send(CloseReason::MaxDuration).is_ok());
    assert!(matches!(
        next_event(&mut over.source, &over.to_agent).await,
        BridgeEvent::AgentEnded(CloseReason::MaxDuration)
    ));
    Ok(())
}


/// Both sides get the same reason, the client before its output closes; a second farewell has nobody left to tell.
#[test]
fn a_farewell_is_said_once_to_both_sides() -> TestResult {
    let ((agent_end, mut agent_hears), (end, mut client_hears)) = (oneshot::channel(), oneshot::channel());
    let (output, mut shown) = mpsc::channel(1);
    say_farewell(Some(Farewell { agent_end, end, output }), CloseReason::IdleTimeout);
    assert_eq!(agent_hears.try_recv()?, CloseReason::IdleTimeout);
    assert_eq!(client_hears.try_recv()?, CloseReason::IdleTimeout);
    assert!(shown.blocking_recv().is_none());
    say_farewell(None, CloseReason::MaxDuration);
    Ok(())
}


#[test]
fn every_item_has_its_event() -> TestResult {
    assert!(matches!(pump_event(Ok(PumpEnd::ClientClosed)), BridgeEvent::BrowserClose));
    for end in [
        PumpEnd::Ended,
        PumpEnd::Dead,
        PumpEnd::SlowClient,
        PumpEnd::Stalled,
        PumpEnd::OverBudget,
        PumpEnd::BadFrame,
        PumpEnd::Broken,
        PumpEnd::Revoked,
    ] {
        assert!(matches!(pump_event(Ok(end)), BridgeEvent::BrowserDead));
    }
    for silent in [AgentItem::Attached, AgentItem::Tick, agent_ended()] {
        assert!(matches!(agent_event(silent), BridgeEvent::Tick));
    }
    assert!(matches!(agent_event(agent_data("x").item), BridgeEvent::AgentData(bytes) if bytes == b"x"));
    assert!(matches!(client_event(client_data("y")), BridgeEvent::BrowserInput(bytes) if bytes == b"y"));
    assert!(matches!(
        client_event(ClientItem::Resize { cols: 1, rows: ROWS }),
        BridgeEvent::BrowserResize { cols: 1, rows } if rows == u32::from(ROWS)
    ));
    assert!(matches!(resize_item(1, u32::from(ROWS)), Ok(ClientItem::Resize { cols: 1, rows: ROWS })));
    let too_wide = u32::from(u16::MAX) + 1;
    assert!(resize_item(too_wide, 1).is_err() && resize_item(1, too_wide).is_err());
    assert_eq!((seconds_of(START), seconds_of(u64::MAX)), (START as i64, i64::MAX));
    Ok(())
}


#[tokio::test]
async fn output_after_the_farewell_is_refused_and_a_pump_that_is_gone_is_not_a_fault() -> TestResult {
    let (output, pump) = mpsc::channel(1);
    let weak = output.downgrade();
    drop(pump);
    assert!(show(&weak, b"x").await.is_ok());
    drop(output);
    assert!(matches!(show(&weak, b"x").await, Err(PeerGone)));
    Ok(())
}


#[tokio::test]
async fn a_row_found_closed_is_no_failure_and_any_other_refusal_is_kept() -> TestResult {
    let (_guard, buffer) = capture();
    assert!(row_outcome(Ok(())).is_ok());
    assert!(!logged(&buffer).contains("already_closed"));
    let closed = StoreError::AlreadyClosed {
        session_id: SESSION.to_owned(),
    };
    assert!(row_outcome(Err(BridgeError::Row(closed))).is_ok());
    assert!(logged(&buffer).contains("already_closed"));
    let named = || SESSION.to_owned();
    let refusals = [
        StoreError::Unknown { session_id: named() },
        StoreError::CloseBeforeOpen { session_id: named() },
        StoreError::RecordingMismatch { session_id: named() },
        StoreError::TenantMismatch,
        StoreError::Invalid { field: "session_id" },
        StoreError::OutOfRange { field: "bytes" },
        StoreError::BadRow { column: "closed_at" },
        StoreError::StoredValue { field: "close_reason" },
        StoreError::Pg(PgError::StatementTimeout { seconds: 1 }),
        busy(),
    ];
    for refusal in refusals {
        let (variant, text) = (discriminant(&refusal), refusal.to_string());
        let kept = row_outcome(Err(BridgeError::Row(refusal)))
            .err()
            .ok_or_else(|| format!("accepted: {text}"))?;
        assert_eq!((discriminant(&kept), kept.to_string()), (variant, text));
    }
    let scope = core_pg::scope::tenant_scope("").err().ok_or("an empty tenant was accepted")?;
    let shown = scope.to_string();
    assert!(row_outcome(Err(BridgeError::Scope(scope))).is_err_and(|error| error.to_string().contains(&shown)));
    let late = tokio::time::timeout(Duration::ZERO, pending::<()>()).await.err().ok_or("no timeout")?;
    let cut = row_outcome(Err(BridgeError::RowLimit(late))).err().ok_or("accepted")?;
    assert!(cut.to_string().contains("20"), "{cut}");
    Ok(())
}


/// The production parts are the runtime's own: one directory handle, one slot count, one policy engine, the documented limits.
#[tokio::test]
async fn the_production_parts_are_shared_by_every_session() -> TestResult {
    let site = shell_site().await?;
    let path = production_path_of(&site)?;
    let (first, second) = (recorder_parts(&path), recorder_parts(&path));
    for parts in [&first, &second] {
        assert!(Arc::ptr_eq(&parts.dir, &path.runtime.recordings));
        assert!(Arc::ptr_eq(&parts.slots.held, &path.runtime.slots.held));
        assert!(Arc::ptr_eq(&parts.policy, &path.runtime.policy));
        assert_eq!(parts.slots.cap, MAX_RECORDER_THREADS);
        assert_eq!(parts.limits, Limits::default());
        let _held = Arc::clone(&path.permits).try_acquire_many_owned(u32::try_from(path.permits.available_permits())?)?;
        assert!(pool_busy(&reserve_once(parts, &core_pg::scope::tenant_scope(TENANT)?, SESSION).await));
    }
    Ok(())
}


/// The production parts of a site over the bench's register, which knows the session or not.
fn on_production_parts(bench: &mut Bench, site: &Site, known: bool) -> TestResult {
    let production = recorder_parts(&*production_path_of(site)?);
    locked(&bench.register).known = known;
    bench.parts = RecorderParts {
        store: Arc::clone(&bench.parts.store),
        ..production
    };
    Ok(())
}


/// The production parts record into the directory opened at the start, wherever its name points now.
#[tokio::test]
async fn the_recordings_directory_is_the_one_opened_at_the_start() -> TestResult {
    let site = shell_site().await?;
    let mut bench = bench()?;
    on_production_parts(&mut bench, &site, true)?;
    let (named, moved) = (site.dir.path().join("recordings"), site.dir.path().join("moved"));
    fs::rename(&named, &moved)?;
    fs::create_dir(&named)?;
    let handle = started(&mut bench)?;
    pump_ends(&mut bench, PumpEnd::ClientClosed)?;
    assert_eq!(outcome_of(handle).await?.reason, CloseReason::UserClose);
    assert_eq!(fs::read_dir(&named)?.count(), 0);
    assert_eq!(fs::read_dir(&moved)?.count(), 1);
    Ok(())
}


/// The two session events reach the process audit log: the requester, the session, a failure, and nothing of the terminal.
#[tokio::test]
async fn a_refused_start_and_an_open_row_are_audited() -> TestResult {
    let site = shell_site().await?;
    let mut refused = bench()?;
    on_production_parts(&mut refused, &site, false)?;
    let handle = started(&mut refused)?;
    assert!(outcome_of(handle).await?.start_refusal.is_some());
    let audit = audit_text(&site)?;
    let lines: Vec<&str> = audit.lines().filter(|line| line.contains("shell.recording_refused")).collect();
    assert_eq!(lines.len(), 1, "{audit}");
    assert!(lines
        .iter()
        .all(|line| line.contains(SESSION) && line.contains(REQUESTER) && line.contains("\"failure\"") && line.contains("shell_id")));

    let mut open = bench()?;
    on_production_parts(&mut open, &site, true)?;
    open.parts.store = store_with(&open.register, |_before| Err(StoreError::BadRow { column: "bench" }));
    let state = Arc::clone(&open.register);
    let recorder = started(&mut open)?;
    pump_of(&mut open)?.input.send(client_data(MARKER)).await?;
    assert_eq!(text_of(open.input.recv().await), MARKER);
    tokio::time::pause();
    pump_ends(&mut open, PumpEnd::ClientClosed)?;
    advanced_until(|| recorder.is_finished()).await?;
    let outcome = outcome_of(recorder).await?;
    assert_eq!(outcome.row, RowClose::Unrecorded);
    assert!(!locked(&state).closes.is_empty());
    let after = audit_text(&site)?;
    assert_eq!(after.matches("shell.close_unrecorded").count(), 1, "{after}");
    assert!(!after.contains(MARKER));
    Ok(())
}


/// The recorder of a session whose wall clock went back between the open and the bridge, over the production parts and the bridge's register.
fn recorded_after_a_step(bridge: &SteppedBridge) -> Result<(Recorded, PumpEnds), TestError> {
    let joined = join(&bridge.path.runtime.terminal, TENANT, SESSION)?;
    let (pump, side) = terminal_channels();
    let parts = RecorderParts {
        store: sql_store(&bridge.register),
        ..recorder_parts(&bridge.path)
    };
    Ok((tokio::spawn(record_session(parts, joined, side)), pump))
}


/// The step ends nothing by itself: what is typed goes through, and the user's own close is the reason of the row and of the file.
#[tokio::test]
async fn a_session_recorded_after_a_step_back_is_not_ended_by_it() -> TestResult {
    let mut bridge = bridge_after_a_step_back().await?;
    let (handle, pump) = recorded_after_a_step(&bridge)?;
    pump.input.try_send(client_data("typed"))?;
    let typed_text = tokio::time::timeout(HANG_GUARD, bridge.ends.input.recv()).await?;
    let heard = pump.pump_end.send(PumpEnd::ClientClosed).is_ok();
    let outcome = outcome_of(handle).await?;
    assert_eq!((outcome.reason, outcome.row), (CloseReason::UserClose, RowClose::Closed { attempts: 1 }));
    assert!(heard);
    assert_eq!(text_of(typed_text), "typed");
    let register = held(&bridge.register);
    let (at, word) = register.closed.clone().ok_or("the row is open")?;
    assert!(word == "user_close" && at >= register.opened_at, "{word} at {at}");
    Ok(())
}


/// The refused start has no header to raise the time to: the session's clock alone puts the close after the open.
#[tokio::test]
async fn a_refused_recording_after_a_step_back_closes_its_row() -> TestResult {
    let bridge = bridge_after_a_step_back().await?;
    held(&bridge.register).used = RECORDING_BUDGET_BYTES_PER_TENANT as i64 + 1;
    let (handle, _pump) = recorded_after_a_step(&bridge)?;
    let outcome = outcome_of(handle).await?;
    assert_eq!(
        (outcome.reason, outcome.row),
        (CloseReason::RecordingFailed, RowClose::Closed { attempts: 1 })
    );
    let register = held(&bridge.register);
    assert_eq!(register.asked, ["read", "budget", "close"]);
    let (at, word) = register.closed.clone().ok_or("the row is open")?;
    assert!(word == "recording_failed" && at >= register.opened_at, "{word} at {at}");
    Ok(())
}


/// A bare close of the recorder that matched nothing while the row is open is audited, never reported as closed.
#[tokio::test]
async fn a_recorders_close_that_matched_nothing_is_audited() -> TestResult {
    let bridge = bridge_after_a_step_back().await?;
    held(&bridge.register).used = RECORDING_BUDGET_BYTES_PER_TENANT as i64 + 1;
    held(&bridge.register).opened_at += i64::try_from(HANG_GUARD.as_secs())? + 1;
    let (handle, _pump) = recorded_after_a_step(&bridge)?;
    assert_eq!(outcome_of(handle).await?.row, RowClose::Unrecorded);
    let register = held(&bridge.register);
    assert_eq!(register.closed, None);
    assert_eq!(register.asked, ["read", "budget", "close", "read", "close", "read", "close", "read"]);
    let audit = audit_text(&bridge.site)?;
    let lines: Vec<&str> = audit.lines().filter(|line| line.contains("shell.close_unrecorded")).collect();
    assert!(
        lines.len() == 1 && lines.iter().all(|line| line.contains(SESSION) && line.contains(REQUESTER)),
        "{audit}"
    );
    Ok(())
}


/// The bench's bridge side, given to a real bridge.
fn bridge_side(bench: &mut Bench) -> Result<(AgentSide, Arc<Reservation>), TestError> {
    let side = AgentSide {
        items: bench.items.take().ok_or("no items")?,
        input: std::mem::replace(&mut bench.input, mpsc::channel(1).1),
        agent_end: std::mem::replace(&mut bench.agent_end, oneshot::channel().1),
        client_end: bench.client_end.take().ok_or("no client end")?,
    };
    Ok((side, bench.slot.take().ok_or("no slot")?))
}


/// Three keys leave, 32 wait before the bridge, one in the recorder's hand and 32 before it: the socket is no longer read, and 10 s later the session ends by name.
#[tokio::test]
async fn a_stalled_paste_ends_by_name() -> TestResult {
    let mut bench = bench()?;
    let (side, reservation) = bridge_side(&mut bench)?;
    let to_bridge = bench.session.as_ref().ok_or("already started")?.0.input.clone();
    let bridge = stalled_bridge(side, reservation).await?;
    tokio::time::pause();
    let handle = started(&mut bench)?;
    let pump = bench.pump.take().ok_or("no pump")?;
    let pasted = KEYS_THAT_LEAVE + QUEUED + 1 + QUEUED;
    for _item in 0..pasted {
        reached(|| pump.input.capacity() > 0).await?;
        pump.input.try_send(client_data("k"))?;
    }
    reached(|| to_bridge.capacity() == 0).await?;
    std::thread::sleep(TURN * QUEUED as u32);
    advance(FORWARD_LIMIT - SECOND).await;
    for _turn in 0..QUEUED {
        std::thread::sleep(TURN);
        yield_now().await;
    }
    assert!(!handle.is_finished() && closes(&bench).is_empty());
    assert_eq!((pump.input.capacity(), to_bridge.capacity()), (0, 0));
    advance(SECOND + TURN).await;
    assert_eq!(outcome_on_a_running_clock(handle).await?.reason, CloseReason::ChannelDead);
    assert_eq!(pump.end.await?, CloseReason::ChannelDead);
    let rows: Vec<String> = closes(&bench).into_iter().map(|row| row.reason).collect();
    assert_eq!(rows, ["channel_dead"]);
    assert_eq!(recording_words(&bench)?, KEYS_THAT_LEAVE + QUEUED + 1);
    stalled_bridge_ends(bridge).await
}
