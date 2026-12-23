mod common;
#[path = "common/disk.rs"]
mod disk;
#[path = "common/gate.rs"]
mod gate;


use common::types::{TestError, TestResult};
use disk::{disk_with, stored, Disk, DiskState, Plan};
use gate::{new_gate, open_gate, Gate, HANG_GUARD};
use remote_shell::bridge::{is_stale, production_recording, reason_of, run_bridge, run_bridge_capped};
use remote_shell::bridge_model::{
    BridgeEvent, BridgeOutcome, Ends, PeerGone, RecordingEnd, RowClose, AUDIT_CLOSE_UNRECORDED, AUDIT_RECORDING_REFUSED, MAX_CLOSE_ATTEMPTS,
    MAX_TERMINAL_SIDE,
};
use remote_shell::error::{PolicyError, StoreError};
use remote_shell::open::MAX_CLOCK_SKEW_SECONDS;
use remote_shell::open_store::CEILING_SECONDS;
use remote_shell::policy::{policy_of, validate_policy, ShellPolicy, ValidatedPolicy};
use remote_shell::recorder::{recorder_send, start_recorder, start_recorder_with};
use remote_shell::recorder_model::{
    FinishReport, Recorder, RecorderError, RecorderSlots, SendFault, WriteReport, RECORDER_CHANNEL_FRAMES, RECORDER_FINISH_DEADLINE_SECONDS,
    RECORDER_SEND_DEADLINE_SECONDS,
};
use remote_shell::recording::{read_recording, Direction, Header, Limits, Recording, MAX_FRAME_BYTES, MIN_FRAMES};
use remote_shell::recording_files_model::{FilesError, StartFault};
use remote_shell::session::{session_step, CloseReason, SessionEvent, SessionState};
use remote_shell::sign::SIGN_LIFETIME_SECONDS;
use remote_shell::store::reason_token;
use remote_shell::store_model::{CloseRecord, OpenRow, SessionRow, SignedBounds};
use remote_shell::types::{FinishFn, Job, Seconds, SyncFn};
use std::cell::{Cell as Counter, RefCell};
use std::collections::VecDeque;
use std::io;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::atomic::Ordering;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;


const START: Seconds = 10_000;


const IDLE: Seconds = 100;


const HALF_IDLE: Seconds = IDLE / 2 + 1;


const MAX: Seconds = 1000;


const STEP: Seconds = 10;


const TENANT: &str = "acme";


const SESSION: &str = "0123456789abcdef0123456789abcdef";


const ADVANCE_WHEN_EMPTY: Seconds = 50;


const HOSTILE_LEN: usize = MAX_FRAME_BYTES + 1;


const QUEUED_TICKS: usize = 8;


const SMALL_CAP: u64 = 5;


const FAILS_BEFORE_SUCCESS: u32 = 2;


const PINNED_ATTEMPTS: u32 = 3;


const DATA_FRAMES: usize = 3;


const FRAMING_FRAMES: u64 = 2;


const TWICE: i64 = 2;


const COLS: u32 = 80;


const ROWS: u32 = 24;


/// Write and flush 0 are the header's, 1 the first chunk's, 2 the second chunk's (or the trailer's).
const STUCK_FRAME: usize = 2;


/// Header, one chunk and the trailer flush once each, then the thread flushes at the close.
const FLUSH_AT_CLOSE: usize = 3;


const OVERSIZED: &str = "oversized";


const STUCK: &[u8] = b"stuck-chunk";


const TRAILER_TOKEN: &[u8] = b"user_close";


/// Two events, then the reading of the close.
const LAST_READING: u32 = 3;


const BUDGET: u64 = 10;


const OVER_BUDGET: u64 = BUDGET + 1;


const FLOOD: usize = 50;


const PINNED_SEND_SECONDS: u64 = 5;


const PINNED_FINISH_SECONDS: u64 = 10;


const TWO_SECONDS: Seconds = 2;


const SLOT_POLLS: u32 = 3000;


const SLOT_POLL_PAUSE: Duration = Duration::from_millis(10);


const REFUSED_RESIZES: u32 = 4;


const ESCAPES: &[u8] = b"\x1b[2J\x1b]0;title\x07\x1b[31mred";


const LOWERED_MAX: Seconds = 600;


const EIGHT_HOURS: Seconds = 28_800;


/// The ceiling of the policy and of the table's own CHECK, written out.
const LARGEST_MAX: Seconds = 43_200;


fn policy() -> Result<ValidatedPolicy, PolicyError> {
    validate_policy(
        &ShellPolicy {
            idle_timeout_seconds: IDLE.unsigned_abs(),
            max_duration_seconds: MAX.unsigned_abs(),
            ..ShellPolicy::default()
        },
        "bridge-policy",
    )
}


fn header() -> Header {
    Header {
        session_id: SESSION.to_owned(),
        tenant: TENANT.to_owned(),
        requester: "alice".to_owned(),
        asset: "srv-1".to_owned(),
        ticket: "CHG-1".to_owned(),
        opened_at: START,
    }
}


/// At the clock reading `at_reading` the disk opens again, and the reading waits until it has flushed `flushes` times.
struct Recovery {
    at_reading: u32,
    gate: Arc<Gate>,
    flushes: usize,
}


/// One call of `ended`: its reason and how many writes the disk had seen by then.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Announced {
    reason: CloseReason,
    writes: usize,
}


struct Rig {
    events: RefCell<VecDeque<(Seconds, BridgeEvent)>>,
    clock: Counter<Seconds>,
    disk: Arc<DiskState>,
    held: Arc<Mutex<usize>>,
    to_agent: RefCell<Vec<Vec<u8>>>,
    to_browser: RefCell<Vec<Vec<u8>>>,
    resizes: RefCell<Vec<(u32, u32)>>,
    rows: RefCell<Vec<CloseRecord>>,
    bare: RefCell<Vec<(CloseReason, Seconds, Option<u64>)>>,
    audits: RefCell<Vec<(String, String)>>,
    announced: RefCell<Vec<Announced>>,
    calls: RefCell<Vec<&'static str>>,
    close_failures: Counter<u32>,
    close_calls: Counter<u32>,
    peers_down: Counter<bool>,
    clock_reads: Counter<u32>,
    recovery: Option<Recovery>,
    announcement_panics: Counter<bool>,
    announcement_takes: Counter<Seconds>,
}


static LOGGING: LazyLock<bool> =
    LazyLock::new(|| tracing::subscriber::set_global_default(tracing_subscriber::fmt().with_writer(io::sink).finish()).is_ok());


fn rig(events: Vec<(Seconds, BridgeEvent)>) -> Rig {
    rig_with(events, Plan::default())
}


fn rig_with(events: Vec<(Seconds, BridgeEvent)>, plan: Plan) -> Rig {
    assert!(*LOGGING);
    Rig {
        events: RefCell::new(events.into()),
        clock: Counter::new(START),
        disk: disk_with(plan),
        held: Arc::new(Mutex::new(0)),
        to_agent: RefCell::new(Vec::new()),
        to_browser: RefCell::new(Vec::new()),
        resizes: RefCell::new(Vec::new()),
        rows: RefCell::new(Vec::new()),
        bare: RefCell::new(Vec::new()),
        audits: RefCell::new(Vec::new()),
        announced: RefCell::new(Vec::new()),
        calls: RefCell::new(Vec::new()),
        close_failures: Counter::new(0),
        close_calls: Counter::new(0),
        peers_down: Counter::new(false),
        clock_reads: Counter::new(0),
        recovery: None,
        announcement_panics: Counter::new(false),
        announcement_takes: Counter::new(0),
    }
}


fn closed(rig: &Rig) -> Result<(), StoreError> {
    rig.close_calls.set(rig.close_calls.get() + 1);
    if rig.close_failures.get() > 0 {
        rig.close_failures.set(rig.close_failures.get() - 1);
        Err(StoreError::BadCursor)
    } else {
        Ok(())
    }
}


fn peer(rig: &Rig, bytes: &[u8], store: &RefCell<Vec<Vec<u8>>>) -> Result<(), PeerGone> {
    if rig.peers_down.get() {
        Err(PeerGone)
    } else {
        store.borrow_mut().push(bytes.to_vec());
        Ok(())
    }
}


const TINY_DEADLINE: Duration = Duration::from_millis(50);


const SLOT_CAP: usize = 4;


fn sync_ok() -> SyncFn {
    Box::new(|| Ok(()))
}


fn disk_of(rig: &Rig) -> Disk {
    Disk {
        state: rig.disk.clone(),
        error_text: "disk",
    }
}


/// The frame that carries `STUCK`, or a trailer, meets a tiny deadline; every other frame has the hang guard's.
fn send_stuck(recorder: &Recorder, frame: Vec<u8>, deadline: Duration) -> Result<(), SendFault> {
    let stuck = [STUCK, TRAILER_TOKEN]
        .iter()
        .any(|mark| frame.windows(mark.len()).any(|window| window == *mark));
    recorder_send(recorder, frame, if stuck { TINY_DEADLINE } else { deadline })
}


fn read_clock(rig: &Rig) -> Seconds {
    rig.clock_reads.set(rig.clock_reads.get() + 1);
    if let Some(recovery) = rig.recovery.as_ref().filter(|recovery| recovery.at_reading == rig.clock_reads.get()) {
        open_gate(&recovery.gate);
        assert!(polled(|| rig.disk.flushes.load(Ordering::SeqCst) >= recovery.flushes));
    }
    rig.clock.get()
}


fn polled(reached: impl Fn() -> bool) -> bool {
    (0..SLOT_POLLS).any(|_attempt| {
        let now = reached();
        if !now {
            std::thread::sleep(SLOT_POLL_PAUSE);
        }
        now
    })
}


fn recording_of(rig: &Rig, capacity: usize, deadlines: (Duration, Duration), sync: SyncFn) -> Result<RecordingEnd, StartFault> {
    let slots = RecorderSlots {
        held: rig.held.clone(),
        cap: SLOT_CAP,
    };
    let recorder = start_recorder(&slots, Box::new(disk_of(rig)), sync, capacity)?;
    Ok(RecordingEnd {
        send_deadline: deadlines.0,
        finish_deadline: deadlines.1,
        ..production_recording(recorder)
    })
}


fn play_session(rig: &Rig, limits: Limits, cap: u64) -> Result<BridgeOutcome, TestError> {
    let started = recording_of(rig, RECORDER_CHANNEL_FRAMES, (HANG_GUARD, HANG_GUARD), sync_ok());
    play_started(rig, limits, cap, started)
}


fn play_started(rig: &Rig, limits: Limits, cap: u64, started: Result<RecordingEnd, StartFault>) -> Result<BridgeOutcome, TestError> {
    let policy = policy()?;
    let mut next = || {
        let (delay, event) = rig.events.borrow_mut().pop_front().unwrap_or((ADVANCE_WHEN_EMPTY, BridgeEvent::Tick));
        rig.clock.set(rig.clock.get() + delay);
        event
    };
    let mut now = || read_clock(rig);
    let mut to_agent = |bytes: &[u8]| peer(rig, bytes, &rig.to_agent);
    let mut to_browser = |bytes: &[u8]| peer(rig, bytes, &rig.to_browser);
    let mut resize = |cols: u32, rows: u32| {
        rig.resizes.borrow_mut().push((cols, rows));
        if rig.peers_down.get() {
            Err(PeerGone)
        } else {
            Ok(())
        }
    };
    let mut close_row = |record: &CloseRecord| {
        rig.calls.borrow_mut().push("row");
        rig.rows.borrow_mut().push(record.clone());
        closed(rig)
    };
    let mut close_bare = |reason: CloseReason, at: Seconds, file_bytes: Option<u64>| {
        rig.calls.borrow_mut().push("bare");
        rig.bare.borrow_mut().push((reason, at, file_bytes));
        closed(rig)
    };
    let mut audit = |action: &str, session: &str| {
        rig.calls.borrow_mut().push("audit");
        rig.audits.borrow_mut().push((action.to_owned(), session.to_owned()));
    };
    let mut ended = |reason: CloseReason| {
        rig.calls.borrow_mut().push("ended");
        rig.announced.borrow_mut().push(Announced {
            reason,
            writes: rig.disk.writes.load(Ordering::SeqCst),
        });
        rig.clock.set(rig.clock.get() + rig.announcement_takes.get());
        if rig.announcement_panics.get() {
            resume_unwind(Box::new("announcement"));
        }
    };
    let ends = Ends {
        next_event: &mut next,
        now: &mut now,
        to_agent: &mut to_agent,
        to_browser: &mut to_browser,
        resize: &mut resize,
        close_row: &mut close_row,
        close_bare: &mut close_bare,
        audit: &mut audit,
        ended: &mut ended,
    };
    Ok(run_bridge_capped(&policy, &header(), limits, started, ends, cap))
}


fn play_default(rig: &Rig) -> Result<BridgeOutcome, TestError> {
    play_session(rig, Limits::default(), u64::MAX)
}


fn input(bytes: &[u8]) -> BridgeEvent {
    BridgeEvent::BrowserInput(bytes.to_vec())
}


fn output(bytes: &[u8]) -> BridgeEvent {
    BridgeEvent::AgentData(bytes.to_vec())
}


fn recorded(rig: &Rig) -> Result<Recording, TestError> {
    let bytes = stored(&rig.disk);
    Ok(read_recording(&mut bytes.as_slice(), &Limits::default())?)
}


#[test]
fn every_end_reason_closes_the_session_once_with_its_token() -> TestResult {
    let cases: Vec<(Vec<(Seconds, BridgeEvent)>, CloseReason)> = vec![
        (vec![(STEP, BridgeEvent::BrowserClose)], CloseReason::UserClose),
        (vec![(STEP, BridgeEvent::AgentEnded(CloseReason::AgentExit))], CloseReason::AgentExit),
        (vec![(STEP, BridgeEvent::BrowserDead)], CloseReason::ChannelDead),
        (vec![(STEP, BridgeEvent::ChannelDead)], CloseReason::ChannelDead),
        (vec![(IDLE, BridgeEvent::Tick)], CloseReason::IdleTimeout),
        (vec![(-IDLE, BridgeEvent::Tick)], CloseReason::ClockSkew),
    ];
    for (events, expected) in cases {
        let fixture = rig(events);
        let outcome = play_default(&fixture)?;
        assert_eq!(outcome.reason, expected);
        assert_eq!(fixture.close_calls.get(), 1);
        assert_eq!(fixture.rows.borrow().len(), 1);
        assert_eq!(outcome.row, RowClose::Closed { attempts: 1 });
    }
    Ok(())
}


#[test]
fn the_maximum_duration_wins_over_a_session_kept_alive_by_input() -> TestResult {
    let keep_alive = (0..=(MAX / STEP)).map(|_number| (STEP, input(b"x"))).collect();
    let fixture = rig(keep_alive);
    let outcome = play_default(&fixture)?;
    assert_eq!(outcome.reason, CloseReason::MaxDuration);
    assert_eq!(fixture.close_calls.get(), 1);
    Ok(())
}


#[test]
fn only_input_refreshes_the_idle_timer() -> TestResult {
    let fixture = rig(vec![(HALF_IDLE, output(b"a")), (HALF_IDLE, output(b"b")), (STEP, output(b"c"))]);
    let outcome = play_default(&fixture)?;
    assert_eq!(outcome.reason, CloseReason::IdleTimeout);
    assert_eq!(fixture.to_browser.borrow().len(), 1);
    let kept = rig(vec![
        (HALF_IDLE, input(b"a")),
        (HALF_IDLE, input(b"b")),
        (STEP, BridgeEvent::BrowserClose),
    ]);
    assert_eq!(play_default(&kept)?.reason, CloseReason::UserClose);
    Ok(())
}


#[test]
fn every_byte_is_recorded_and_forwarded_and_read_back_verbatim() -> TestResult {
    let fixture = rig(vec![
        (STEP, input(b"ls\n")),
        (STEP, output(ESCAPES)),
        (STEP, input(b"secret\n")),
        (STEP, BridgeEvent::BrowserClose),
    ]);
    let outcome = play_default(&fixture)?;
    assert_eq!(fixture.to_agent.borrow().clone(), vec![b"ls\n".to_vec(), b"secret\n".to_vec()]);
    assert_eq!(fixture.to_browser.borrow().first().map(Vec::as_slice), Some(ESCAPES));
    let recording = recorded(&fixture)?;
    assert_eq!(recording.frames.len(), DATA_FRAMES);
    let second = recording.frames.get(1).ok_or("frame")?;
    assert_eq!((second.direction, second.bytes.as_slice()), (Direction::Out, ESCAPES));
    assert_eq!(recording.trailer.reason, "user_close");
    assert_eq!(Some(recording.final_hash), outcome.final_hash);
    let rows = fixture.rows.borrow();
    let close = rows.first().ok_or("row")?;
    assert_eq!(close.final_hash, recording.final_hash);
    assert_eq!(close.bytes, stored(&fixture.disk).len() as u64);
    assert_eq!(close.frames, recording.frames.len() as u64 + FRAMING_FRAMES);
    assert_eq!(close.header, header());
    assert_eq!(close.trailer.seq, recording.trailer.seq);
    assert!(!outcome.recorder_detached);
    Ok(())
}


fn flood() -> Vec<(Seconds, BridgeEvent)> {
    (0..FLOOD).map(|_number| (TWO_SECONDS, input(b"x"))).collect()
}


/// The file size each recording-less close reported to the register.
fn bare_bytes(rig: &Rig) -> Vec<Option<u64>> {
    rig.bare.borrow().iter().map(|(_reason, _at, file_bytes)| *file_bytes).collect()
}


fn assert_unrecorded(fixture: &Rig, outcome: &BridgeOutcome) {
    assert_eq!((outcome.reason, outcome.final_hash), (CloseReason::RecordingFailed, None));
    assert_eq!(outcome.row, RowClose::Closed { attempts: 1 });
    assert_eq!(bare_bytes(fixture), vec![Some(outcome.bytes)]);
    assert!(outcome.bytes > 0 && outcome.start_refusal.is_none());
    assert!(fixture.rows.borrow().is_empty());
}


#[test]
fn a_disk_that_dies_after_the_header_lets_no_input_reach_the_agent() -> TestResult {
    let fixture = rig_with(
        flood(),
        Plan {
            failing_writes: 1..usize::MAX,
            ..Plan::default()
        },
    );
    let outcome = play_default(&fixture)?;
    assert_unrecorded(&fixture, &outcome);
    assert!(fixture.to_agent.borrow().is_empty());
    assert_eq!(fixture.events.borrow().len(), FLOOD - 1);
    assert!(!outcome.recorder_detached);
    Ok(())
}


#[test]
fn a_write_or_flush_error_at_one_frame_ends_the_session_there_even_when_the_disk_recovers() -> TestResult {
    let write = Plan {
        failing_writes: STUCK_FRAME..STUCK_FRAME + 1,
        ..Plan::default()
    };
    let flush = Plan {
        failing_flushes: STUCK_FRAME..STUCK_FRAME + 1,
        ..Plan::default()
    };
    for plan in [write, flush] {
        let fixture = rig_with(vec![(STEP, input(b"first")), (STEP, output(b"second")), (STEP, input(b"third"))], plan);
        let outcome = play_default(&fixture)?;
        assert_unrecorded(&fixture, &outcome);
        assert_eq!(fixture.to_agent.borrow().clone(), vec![b"first".to_vec()]);
        assert!(fixture.to_browser.borrow().is_empty());
        assert_eq!(fixture.events.borrow().len(), 1);
        assert_eq!(fixture.disk.writes.load(Ordering::SeqCst), STUCK_FRAME + 1);
        assert!(!outcome.recorder_detached);
    }
    Ok(())
}


#[test]
fn a_header_the_disk_refuses_ends_the_session_before_any_event_and_reports_its_bytes() -> TestResult {
    let whole = rig(vec![(STEP, BridgeEvent::BrowserClose)]);
    play_default(&whole)?;
    let fixture = rig_with(
        flood(),
        Plan {
            failing_flushes: 0..1,
            ..Plan::default()
        },
    );
    let outcome = play_default(&fixture)?;
    assert_unrecorded(&fixture, &outcome);
    assert_eq!(fixture.events.borrow().len(), FLOOD);
    assert!(fixture.to_agent.borrow().is_empty());
    let header_bytes = stored(&fixture.disk);
    assert!(!header_bytes.is_empty() && stored(&whole.disk).starts_with(&header_bytes));
    assert_eq!((outcome.frames, outcome.bytes), (1, header_bytes.len() as u64));
    assert!(!outcome.recorder_detached);
    Ok(())
}


#[test]
fn a_disk_blocked_at_the_header_ends_the_session_before_any_event_and_detaches_the_thread() -> TestResult {
    let gate = new_gate();
    let fixture = rig_with(
        flood(),
        Plan {
            blocked_write: Some((0, gate.clone())),
            ..Plan::default()
        },
    );
    let started = recording_of(&fixture, RECORDER_CHANNEL_FRAMES, (TINY_DEADLINE, HANG_GUARD), sync_ok());
    let outcome = play_started(&fixture, Limits::default(), u64::MAX, started)?;
    assert_unrecorded(&fixture, &outcome);
    assert_eq!(fixture.events.borrow().len(), FLOOD);
    assert!(fixture.to_agent.borrow().is_empty());
    assert!(outcome.recorder_detached);
    assert_eq!(*fixture.held.lock().map_err(|_poison| "lock")?, 1);
    open_gate(&gate);
    wait_slots(&fixture.held, 0)?;
    assert_eq!((outcome.frames, outcome.bytes), (1, stored(&fixture.disk).len() as u64));
    Ok(())
}


fn stuck_session(gate: &Arc<Gate>) -> Rig {
    rig_with(
        vec![(STEP, input(b"first")), (STEP, input(STUCK)), (STEP, input(b"third"))],
        Plan {
            blocked_write: Some((STUCK_FRAME, gate.clone())),
            ..Plan::default()
        },
    )
}


fn play_stuck(fixture: &Rig) -> Result<BridgeOutcome, TestError> {
    let started = recording_of(fixture, RECORDER_CHANNEL_FRAMES, (HANG_GUARD, HANG_GUARD), sync_ok()).map(|recording| RecordingEnd {
        send: send_stuck,
        ..recording
    });
    play_started(fixture, Limits::default(), u64::MAX, started)
}


#[test]
fn a_disk_blocked_at_one_frame_forwards_the_frames_before_it_and_not_that_one() -> TestResult {
    let gate = new_gate();
    let fixture = stuck_session(&gate);
    let outcome = play_stuck(&fixture)?;
    assert_unrecorded(&fixture, &outcome);
    assert_eq!(fixture.to_agent.borrow().clone(), vec![b"first".to_vec()]);
    assert_eq!(fixture.events.borrow().len(), 1);
    assert!(outcome.recorder_detached);
    assert_eq!(*fixture.held.lock().map_err(|_poison| "lock")?, 1);
    open_gate(&gate);
    wait_slots(&fixture.held, 0)
}


#[test]
fn a_disk_that_answers_after_the_timeout_gets_no_trailer_and_the_row_no_hash() -> TestResult {
    let gate = new_gate();
    let fixture = Rig {
        recovery: Some(Recovery {
            at_reading: LAST_READING,
            gate: gate.clone(),
            flushes: STUCK_FRAME + 1,
        }),
        ..stuck_session(&gate)
    };
    let outcome = play_stuck(&fixture)?;
    assert_eq!(fixture.clock_reads.get(), LAST_READING);
    assert_unrecorded(&fixture, &outcome);
    assert_eq!(fixture.to_agent.borrow().clone(), vec![b"first".to_vec()]);
    assert!(outcome.recorder_detached);
    wait_slots(&fixture.held, 0)?;
    assert_eq!(fixture.disk.writes.load(Ordering::SeqCst), STUCK_FRAME + 1);
    Ok(())
}


fn wait_slots(held: &Mutex<usize>, expected: usize) -> TestResult {
    assert!(polled(|| *held.lock().unwrap_or_else(PoisonError::into_inner) == expected));
    Ok(())
}


#[test]
fn a_trailer_the_blocked_disk_cannot_store_closes_the_row_without_a_hash_and_detaches_the_thread() -> TestResult {
    let gate = new_gate();
    let fixture = rig_with(
        vec![(STEP, input(b"ls")), (STEP, BridgeEvent::BrowserClose)],
        Plan {
            blocked_write: Some((STUCK_FRAME, gate.clone())),
            ..Plan::default()
        },
    );
    let outcome = play_stuck(&fixture)?;
    assert_unrecorded(&fixture, &outcome);
    assert!(outcome.recorder_detached);
    assert_eq!(fixture.to_agent.borrow().len(), 1);
    open_gate(&gate);
    wait_slots(&fixture.held, 0)
}


#[test]
fn a_trailer_the_chain_refuses_at_its_frame_cap_closes_the_row_without_a_hash() -> TestResult {
    let limits = Limits {
        max_frames: MIN_FRAMES,
        ..Limits::default()
    };
    let fixture = rig(vec![(STEP, input(b"one")), (STEP, BridgeEvent::BrowserClose)]);
    let outcome = play_session(&fixture, limits, u64::MAX)?;
    assert_eq!(outcome.reason, CloseReason::RecordingFailed);
    assert_eq!(outcome.final_hash, None);
    assert_eq!(outcome.frames, MIN_FRAMES);
    assert!(!outcome.recorder_detached);
    assert_eq!(fixture.to_agent.borrow().len(), 1);
    assert!(fixture.rows.borrow().is_empty());
    assert_eq!(fixture.bare.borrow().len(), 1);
    Ok(())
}


#[test]
fn limits_the_chain_refuses_end_the_session_before_any_event() -> TestResult {
    let fixture = rig(vec![(STEP, input(b"never"))]);
    let limits = Limits {
        max_frames: 0,
        ..Limits::default()
    };
    let outcome = play_session(&fixture, limits, u64::MAX)?;
    assert_eq!(outcome.reason, CloseReason::RecordingFailed);
    assert_eq!(fixture.events.borrow().len(), 1);
    assert!(fixture.to_agent.borrow().is_empty());
    assert_eq!(bare_bytes(&fixture), vec![Some(0)]);
    assert!(fixture.audits.borrow().is_empty() && outcome.start_refusal.is_none());
    Ok(())
}


#[test]
fn a_disk_that_hangs_at_the_flush_detaches_the_thread_and_keeps_its_slot() -> TestResult {
    let gate = new_gate();
    let fixture = rig_with(
        vec![(STEP, input(b"ls")), (STEP, BridgeEvent::BrowserClose)],
        Plan {
            blocked_flush: Some((FLUSH_AT_CLOSE, gate.clone())),
            ..Plan::default()
        },
    );
    let started = recording_of(&fixture, RECORDER_CHANNEL_FRAMES, (HANG_GUARD, TINY_DEADLINE), sync_ok());
    let outcome = play_started(&fixture, Limits::default(), u64::MAX, started)?;
    assert!(outcome.recorder_detached);
    assert_eq!(outcome.reason, CloseReason::RecordingFailed);
    assert_eq!(outcome.final_hash, None);
    assert!(fixture.rows.borrow().is_empty());
    assert_eq!(fixture.bare.borrow().len(), 1);
    assert_eq!(*fixture.held.lock().map_err(|_poison| "lock")?, 1);
    open_gate(&gate);
    wait_slots(&fixture.held, 0)
}


#[test]
fn a_refused_recording_still_reports_the_frames_bytes_and_refused_resizes_it_saw() -> TestResult {
    let events = vec![
        (STEP, BridgeEvent::BrowserResize { cols: 0, rows: ROWS }),
        (STEP, input(b"ls")),
        (STEP, BridgeEvent::BrowserClose),
    ];
    let fixture = rig_with(
        events,
        Plan {
            failing_flushes: FLUSH_AT_CLOSE..usize::MAX,
            ..Plan::default()
        },
    );
    let outcome = play_default(&fixture)?;
    assert_eq!(outcome.reason, CloseReason::RecordingFailed);
    assert_eq!(outcome.resizes_refused, 1);
    assert_eq!(outcome.frames, FRAMING_FRAMES + 1);
    assert_eq!(outcome.bytes, stored(&fixture.disk).len() as u64);
    assert!(outcome.bytes > 0);
    Ok(())
}


#[test]
fn a_flush_or_sync_error_closes_the_row_without_a_hash() -> TestResult {
    let flush = rig_with(
        vec![(STEP, input(b"ls")), (STEP, BridgeEvent::BrowserClose)],
        Plan {
            failing_flushes: FLUSH_AT_CLOSE..usize::MAX,
            ..Plan::default()
        },
    );
    let flushed = play_default(&flush)?;
    assert_eq!((flushed.reason, flushed.final_hash), (CloseReason::RecordingFailed, None));
    let sync = rig(vec![(STEP, BridgeEvent::BrowserClose)]);
    let started = recording_of(
        &sync,
        RECORDER_CHANNEL_FRAMES,
        (HANG_GUARD, HANG_GUARD),
        Box::new(|| Err(io::Error::other("sync"))),
    );
    let synced = play_started(&sync, Limits::default(), u64::MAX, started)?;
    assert_eq!((synced.reason, synced.final_hash), (CloseReason::RecordingFailed, None));
    assert!(flush.rows.borrow().is_empty() && sync.rows.borrow().is_empty());
    assert_eq!(sync.bare.borrow().len(), 1);
    Ok(())
}


fn short_report(recorder: Recorder, _deadline: Duration) -> FinishReport {
    drop(recorder);
    FinishReport::Finished(WriteReport {
        bytes_written: 1,
        error: None,
    })
}


fn lost_report(recorder: Recorder, _deadline: Duration) -> FinishReport {
    drop(recorder);
    FinishReport::Lost
}


#[test]
fn a_file_shorter_than_the_chain_or_a_lost_report_never_closes_the_row_with_a_hash() -> TestResult {
    for finish in [short_report as FinishFn, lost_report] {
        let fixture = rig(vec![(STEP, input(b"ls")), (STEP, BridgeEvent::BrowserClose)]);
        let started = recording_of(&fixture, RECORDER_CHANNEL_FRAMES, (HANG_GUARD, HANG_GUARD), sync_ok())
            .map(|recording| RecordingEnd { finish, ..recording });
        let outcome = play_started(&fixture, Limits::default(), u64::MAX, started)?;
        assert_eq!(
            (outcome.reason, outcome.final_hash, outcome.recorder_detached),
            (CloseReason::RecordingFailed, None, false)
        );
        assert!(fixture.rows.borrow().is_empty());
        assert_eq!(fixture.bare.borrow().len(), 1);
    }
    Ok(())
}


fn drop_job(job: Job) -> io::Result<()> {
    drop(job);
    Ok(())
}


#[test]
fn a_recorder_thread_that_is_gone_ends_the_session_before_any_event() -> TestResult {
    let fixture = rig(vec![(STEP, input(b"never"))]);
    let slots = RecorderSlots {
        held: fixture.held.clone(),
        cap: SLOT_CAP,
    };
    let recorder = start_recorder_with(drop_job, &slots, Box::new(disk_of(&fixture)), sync_ok(), RECORDER_CHANNEL_FRAMES)?;
    let outcome = play_started(&fixture, Limits::default(), u64::MAX, Ok(production_recording(recorder)))?;
    assert_eq!(outcome.reason, CloseReason::RecordingFailed);
    assert_eq!(fixture.events.borrow().len(), 1);
    assert!(fixture.to_agent.borrow().is_empty());
    assert_eq!(bare_bytes(&fixture), vec![Some(outcome.bytes)]);
    assert!(outcome.bytes > 0);
    assert_eq!(*fixture.held.lock().map_err(|_poison| "lock")?, 0);
    Ok(())
}


#[test]
fn a_session_over_the_thread_cap_ends_recording_failed_before_any_event_and_the_next_one_is_served() -> TestResult {
    let fixture = rig(vec![(STEP, input(b"never"))]);
    let slots = RecorderSlots {
        held: fixture.held.clone(),
        cap: 0,
    };
    let refused = start_recorder(&slots, Box::new(disk_of(&fixture)), sync_ok(), RECORDER_CHANNEL_FRAMES).map(production_recording);
    assert_eq!(refused.as_ref().err(), Some(&RecorderError::TooMany));
    let outcome = play_started(&fixture, Limits::default(), u64::MAX, refused.map_err(StartFault::from))?;
    assert_eq!(outcome.reason, CloseReason::RecordingFailed);
    assert_eq!(fixture.events.borrow().len(), 1);
    assert!(fixture.to_agent.borrow().is_empty());
    assert_eq!(bare_bytes(&fixture), vec![None]);
    let next = rig(vec![(STEP, BridgeEvent::BrowserClose)]);
    assert_eq!(play_default(&next)?.reason, CloseReason::UserClose);
    Ok(())
}


#[test]
fn two_bridges_for_one_session_close_the_row_once() -> TestResult {
    let closes: Mutex<u32> = Mutex::default();
    let mut closed = 0;
    for _number in 0..TWICE {
        let fixture = rig(vec![(STEP, BridgeEvent::BrowserClose)]);
        let policy = policy()?;
        let started = recording_of(&fixture, RECORDER_CHANNEL_FRAMES, (HANG_GUARD, HANG_GUARD), sync_ok());
        let mut next = || BridgeEvent::BrowserClose;
        let mut now = || START;
        let mut agent = |_bytes: &[u8]| Ok(());
        let mut browser = |_bytes: &[u8]| Ok(());
        let mut resize = |_cols: u32, _rows: u32| Ok(());
        let mut close_row = |_record: &CloseRecord| {
            let mut count = closes.lock().unwrap_or_else(PoisonError::into_inner);
            *count += 1;
            if *count == 1 {
                Ok(())
            } else {
                Err(StoreError::BadCursor)
            }
        };
        let mut close_bare = |_reason: CloseReason, _at: Seconds, _bytes: Option<u64>| Ok(());
        let mut audit = |_action: &str, _session: &str| {};
        let ends = Ends {
            next_event: &mut next,
            now: &mut now,
            to_agent: &mut agent,
            to_browser: &mut browser,
            resize: &mut resize,
            close_row: &mut close_row,
            close_bare: &mut close_bare,
            audit: &mut audit,
            ended: &mut |_reason: CloseReason| {},
        };
        let outcome = run_bridge(&policy, &header(), Limits::default(), started, ends);
        closed += usize::from(matches!(outcome.row, RowClose::Closed { .. }));
    }
    assert_eq!(closed, 1);
    Ok(())
}


#[test]
fn a_recording_at_its_cap_loses_its_trailer_and_the_row_closes_without_a_recording() -> TestResult {
    let limits = Limits {
        max_frames: MIN_FRAMES,
        ..Limits::default()
    };
    let fixture = rig(vec![(STEP, input(b"one")), (STEP, input(b"two"))]);
    let outcome = play_session(&fixture, limits, u64::MAX)?;
    assert_eq!(outcome.reason, CloseReason::RecordingFailed);
    assert_eq!(fixture.to_agent.borrow().len(), 1);
    assert!(fixture.rows.borrow().is_empty());
    assert_eq!(bare_bytes(&fixture), vec![Some(outcome.bytes)]);
    assert_eq!(outcome.bytes, stored(&fixture.disk).len() as u64);
    assert_eq!(outcome.final_hash, None);
    assert_eq!(outcome.frames, MIN_FRAMES);
    Ok(())
}


#[test]
fn a_recording_that_cannot_start_is_audited_and_named_and_reads_no_event() -> TestResult {
    let refusals = [
        (
            StartFault::BudgetFull {
                used: OVER_BUDGET,
                budget: BUDGET,
            },
            None,
            "recording budget full: 11 bytes used or reserved, 10 allowed",
        ),
        (StartFault::NotOpen, None, "the session has no open row in the register"),
        (
            StartFault::Files(FilesError::AlreadyRecorded),
            None,
            "the session already has a recording file",
        ),
        (StartFault::Store(StoreError::BadCursor), None, "the page cursor is malformed"),
        (StartFault::Recorder(RecorderError::TooMany), None, "too many recorder threads"),
        (
            StartFault::Recorder(RecorderError::Spawn(io::ErrorKind::WouldBlock)),
            Some(0),
            "recorder thread did not start: WouldBlock",
        ),
    ];
    for (refusal, file_bytes, text) in refusals {
        let fixture = rig(vec![(STEP, input(b"never"))]);
        let outcome = play_started(&fixture, Limits::default(), u64::MAX, Err(refusal))?;
        assert_eq!((outcome.reason, outcome.bytes), (CloseReason::RecordingFailed, 0));
        assert_eq!(outcome.start_refusal.as_deref(), Some(text));
        assert_eq!(
            fixture.audits.borrow().clone(),
            vec![(AUDIT_RECORDING_REFUSED.to_owned(), SESSION.to_owned())]
        );
        assert_eq!(bare_bytes(&fixture), vec![file_bytes], "{text}");
        assert_eq!(fixture.events.borrow().len(), 1);
        assert!(fixture.to_agent.borrow().is_empty());
    }
    assert_eq!(AUDIT_RECORDING_REFUSED, "shell.recording_refused");
    Ok(())
}


#[test]
fn an_oversized_chunk_whose_trailer_then_fails_is_recorded_recording_failed() -> TestResult {
    let fixture = rig_with(
        vec![(STEP, input(&vec![b'a'; HOSTILE_LEN]))],
        Plan {
            failing_writes: 1..usize::MAX,
            ..Plan::default()
        },
    );
    let outcome = play_default(&fixture)?;
    assert_unrecorded(&fixture, &outcome);
    assert_eq!(outcome.trailer_reason, "recording_failed");
    Ok(())
}


#[test]
fn an_oversized_message_from_either_side_ends_the_session_and_is_never_recorded_or_forwarded() -> TestResult {
    for hostile in [input(&vec![b'a'; HOSTILE_LEN]), output(&vec![b'a'; HOSTILE_LEN])] {
        let fixture = rig(vec![(STEP, hostile)]);
        let outcome = play_default(&fixture)?;
        assert_eq!(outcome.reason, CloseReason::Oversized);
        assert_eq!(outcome.trailer_reason, OVERSIZED);
        assert_eq!(fixture.rows.borrow().first().map(|record| record.reason), Some(CloseReason::Oversized));
        assert!(fixture.to_agent.borrow().is_empty() && fixture.to_browser.borrow().is_empty());
        assert!(recorded(&fixture)?.frames.is_empty());
        assert_eq!(recorded(&fixture)?.trailer.reason, OVERSIZED);
    }
    let exact = rig(vec![(STEP, input(&vec![b'a'; MAX_FRAME_BYTES])), (STEP, BridgeEvent::BrowserClose)]);
    assert_eq!(play_default(&exact)?.reason, CloseReason::UserClose);
    assert_eq!(recorded(&exact)?.frames.len(), 1);
    Ok(())
}


#[test]
fn a_resize_out_of_range_is_refused_alone_and_counted() -> TestResult {
    let sizes = [
        (0, ROWS),
        (COLS, 0),
        (MAX_TERMINAL_SIDE + 1, ROWS),
        (COLS, MAX_TERMINAL_SIDE + 1),
        (COLS, ROWS),
        (1, 1),
        (MAX_TERMINAL_SIDE, MAX_TERMINAL_SIDE),
    ];
    let mut events: Vec<(Seconds, BridgeEvent)> = sizes
        .iter()
        .map(|(cols, rows)| (STEP, BridgeEvent::BrowserResize { cols: *cols, rows: *rows }))
        .collect();
    events.push((STEP, BridgeEvent::BrowserClose));
    let fixture = rig(events);
    let outcome = play_default(&fixture)?;
    assert_eq!(outcome.reason, CloseReason::UserClose);
    assert_eq!(outcome.resizes_refused, REFUSED_RESIZES);
    assert_eq!(
        fixture.resizes.borrow().clone(),
        vec![(COLS, ROWS), (1, 1), (MAX_TERMINAL_SIDE, MAX_TERMINAL_SIDE)]
    );
    Ok(())
}


#[test]
fn a_peer_that_cannot_take_bytes_or_a_resize_ends_the_session_channel_dead() -> TestResult {
    for event in [input(b"x"), output(b"x"), BridgeEvent::BrowserResize { cols: COLS, rows: ROWS }] {
        let fixture = rig(vec![(STEP, event)]);
        fixture.peers_down.set(true);
        assert_eq!(play_default(&fixture)?.reason, CloseReason::ChannelDead);
    }
    Ok(())
}


#[test]
fn an_empty_session_records_the_header_and_the_trailer_only() -> TestResult {
    let fixture = rig(vec![(STEP, BridgeEvent::BrowserClose)]);
    let outcome = play_default(&fixture)?;
    assert_eq!(outcome.frames, MIN_FRAMES);
    let recording = recorded(&fixture)?;
    assert!(recording.frames.is_empty());
    assert_eq!(recording.header, header());
    Ok(())
}


#[test]
fn a_close_that_fails_is_retried_at_most_the_cap_then_audited_and_the_recording_stays() -> TestResult {
    let fixture = rig(vec![(STEP, BridgeEvent::BrowserClose)]);
    fixture.close_failures.set(u32::MAX);
    let outcome = play_default(&fixture)?;
    assert_eq!(MAX_CLOSE_ATTEMPTS, PINNED_ATTEMPTS);
    assert_eq!(fixture.close_calls.get(), PINNED_ATTEMPTS);
    assert_eq!(outcome.row, RowClose::Unrecorded);
    assert_eq!(
        fixture.audits.borrow().clone(),
        vec![(AUDIT_CLOSE_UNRECORDED.to_owned(), SESSION.to_owned())]
    );
    assert!(!stored(&fixture.disk).is_empty());
    let bare = rig_with(
        vec![(STEP, BridgeEvent::BrowserClose)],
        Plan {
            failing_writes: 0..1,
            ..Plan::default()
        },
    );
    bare.close_failures.set(u32::MAX);
    assert_eq!(play_default(&bare)?.row, RowClose::Unrecorded);
    assert_eq!(bare.close_calls.get(), MAX_CLOSE_ATTEMPTS);
    assert_eq!(bare.audits.borrow().len(), 1);
    Ok(())
}


#[test]
fn a_close_that_succeeds_on_the_last_attempt_is_not_audited() -> TestResult {
    let fixture = rig(vec![(STEP, BridgeEvent::BrowserClose)]);
    fixture.close_failures.set(FAILS_BEFORE_SUCCESS);
    let outcome = play_default(&fixture)?;
    assert_eq!(
        outcome.row,
        RowClose::Closed {
            attempts: MAX_CLOSE_ATTEMPTS
        }
    );
    assert_eq!(fixture.close_calls.get(), MAX_CLOSE_ATTEMPTS);
    assert!(fixture.audits.borrow().is_empty());
    Ok(())
}


#[test]
fn a_bridge_that_outlives_its_event_cap_ends_channel_dead() -> TestResult {
    let ticks = vec![(0, BridgeEvent::Tick); QUEUED_TICKS];
    let fixture = rig(ticks);
    let outcome = play_session(&fixture, Limits::default(), SMALL_CAP)?;
    assert_eq!(outcome.reason, CloseReason::ChannelDead);
    assert_eq!(fixture.events.borrow().len(), QUEUED_TICKS - SMALL_CAP as usize);
    Ok(())
}


#[test]
fn the_production_entry_point_runs_the_same_session() -> TestResult {
    let policy = policy()?;
    let fixture = rig(Vec::new());
    let slots = RecorderSlots {
        held: fixture.held.clone(),
        cap: SLOT_CAP,
    };
    let recorder = start_recorder(&slots, Box::new(disk_of(&fixture)), sync_ok(), RECORDER_CHANNEL_FRAMES)?;
    let started = production_recording(recorder);
    assert_eq!(started.send_deadline, Duration::from_secs(RECORDER_SEND_DEADLINE_SECONDS));
    assert_eq!(started.finish_deadline, Duration::from_secs(RECORDER_FINISH_DEADLINE_SECONDS));
    assert_eq!(
        (RECORDER_SEND_DEADLINE_SECONDS, RECORDER_FINISH_DEADLINE_SECONDS),
        (PINNED_SEND_SECONDS, PINNED_FINISH_SECONDS)
    );
    let mut announced = Vec::new();
    let mut next = || BridgeEvent::BrowserClose;
    let mut now = || START;
    let mut agent = |_bytes: &[u8]| Ok(());
    let mut browser = |_bytes: &[u8]| Ok(());
    let mut resize = |_cols: u32, _rows: u32| Ok(());
    let mut close_row = |_record: &CloseRecord| Ok(());
    let mut close_bare = |_reason: CloseReason, _at: Seconds, _bytes: Option<u64>| Ok(());
    let mut audit = |_action: &str, _session: &str| {};
    let ends = Ends {
        next_event: &mut next,
        now: &mut now,
        to_agent: &mut agent,
        to_browser: &mut browser,
        resize: &mut resize,
        close_row: &mut close_row,
        close_bare: &mut close_bare,
        audit: &mut audit,
        ended: &mut |reason: CloseReason| announced.push(reason),
    };
    let outcome = run_bridge(&policy, &header(), Limits::default(), Ok(started), ends);
    assert_eq!(outcome.reason, CloseReason::UserClose);
    assert_eq!(announced, vec![CloseReason::UserClose]);
    assert!(!stored(&fixture.disk).is_empty());
    Ok(())
}


/// Every reason a frame session gives, with its register token.
const AGENT_SIDE: [(CloseReason, &str); 7] = [
    (CloseReason::AgentExit, "agent_exit"),
    (CloseReason::UnauthenticatedEnd, "unauthenticated_end"),
    (CloseReason::FrameError, "frame_error"),
    (CloseReason::CountMismatch, "count_mismatch"),
    (CloseReason::ClaimFailed, "claim_failed"),
    (CloseReason::SecretExpired, "secret_expired"),
    (CloseReason::ChannelDead, "channel_dead"),
];


/// Every other reason: never the agent side's to give.
const NOT_AGENT_SIDE: [CloseReason; 8] = [
    CloseReason::IdleTimeout,
    CloseReason::MaxDuration,
    CloseReason::RecordingFailed,
    CloseReason::UserClose,
    CloseReason::ClockSkew,
    CloseReason::IssueFailed,
    CloseReason::Abandoned,
    CloseReason::Oversized,
];


fn assert_ended(fixture: &Rig, outcome: &BridgeOutcome, reason: CloseReason, token: &str) -> TestResult {
    assert_eq!((outcome.reason, outcome.trailer_reason.as_str()), (reason, token));
    let recording = recorded(fixture)?;
    assert_eq!(recording.trailer.reason, token);
    let rows = fixture.rows.borrow();
    assert_eq!(rows.len(), 1);
    let close = rows.first().ok_or("row")?;
    assert_eq!((close.reason, close.trailer.reason.as_str()), (reason, token));
    assert_eq!(close.final_hash, recording.final_hash);
    assert_eq!(announced(fixture), vec![reason]);
    assert!(fixture.bare.borrow().is_empty());
    Ok(())
}


fn announced(fixture: &Rig) -> Vec<CloseReason> {
    fixture.announced.borrow().iter().map(|call| call.reason).collect()
}


#[test]
fn each_agent_side_reason_reaches_the_trailer_and_the_row() -> TestResult {
    for (reason, token) in AGENT_SIDE {
        let fixture = rig(vec![(STEP, output(b"bye")), (STEP, BridgeEvent::AgentEnded(reason))]);
        let outcome = play_default(&fixture)?;
        assert_ended(&fixture, &outcome, reason, token)?;
    }
    Ok(())
}


#[derive(Clone, Default)]
struct LogSink(Arc<Mutex<Vec<u8>>>);


impl io::Write for LogSink {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


#[test]
fn a_reason_no_agent_side_gives_becomes_channel_dead_with_one_error() -> TestResult {
    for reason in NOT_AGENT_SIDE {
        let log = LogSink::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish();
        let fixture = rig(vec![(STEP, BridgeEvent::AgentEnded(reason))]);
        let outcome = tracing::subscriber::with_default(subscriber, || play_default(&fixture))?;
        assert_ended(&fixture, &outcome, CloseReason::ChannelDead, "channel_dead")?;
        let text = String::from_utf8(log.0.lock().map_err(|_poison| "log")?.clone())?;
        assert_eq!(text.matches("ERROR").count(), 1, "{text}");
        assert!(text.contains(reason_token(reason)), "{text}");
    }
    Ok(())
}


#[test]
fn a_browser_close_is_still_user_close() -> TestResult {
    let fixture = rig(vec![(STEP, BridgeEvent::BrowserClose)]);
    let outcome = play_default(&fixture)?;
    assert_ended(&fixture, &outcome, CloseReason::UserClose, "user_close")
}


#[test]
fn an_end_after_the_idle_timeout_keeps_idle_timeout() -> TestResult {
    let checked = policy()?;
    let open = SessionState::Open {
        opened_at: START,
        last_activity: START,
    };
    let exit = SessionEvent::Ended(CloseReason::AgentExit);
    let idle = session_step(&checked, open, SessionEvent::Tick, START + IDLE);
    assert_eq!(idle, SessionState::Closed(CloseReason::IdleTimeout));
    assert_eq!(session_step(&checked, idle, exit, START + IDLE), idle);
    let exited = session_step(&checked, open, exit, START + STEP);
    assert_eq!(exited, SessionState::Closed(CloseReason::AgentExit));
    assert_eq!(session_step(&checked, exited, SessionEvent::Tick, START + IDLE), exited);
    Ok(())
}


#[test]
fn of_two_ends_in_one_batch_the_first_closes_the_row_once() -> TestResult {
    let exit = || (STEP, BridgeEvent::AgentEnded(CloseReason::AgentExit));
    let close = || (STEP, BridgeEvent::BrowserClose);
    for (events, reason, token) in [
        (vec![close(), exit()], CloseReason::UserClose, "user_close"),
        (vec![exit(), close()], CloseReason::AgentExit, "agent_exit"),
    ] {
        let fixture = rig(events);
        let outcome = play_default(&fixture)?;
        assert_ended(&fixture, &outcome, reason, token)?;
        assert_eq!(fixture.close_calls.get(), 1);
        assert_eq!(fixture.events.borrow().len(), 1);
    }
    Ok(())
}


#[test]
fn the_end_is_announced_before_the_trailer() -> TestResult {
    let fixture = rig(vec![(STEP, input(b"ls")), (IDLE, BridgeEvent::Tick)]);
    let outcome = play_default(&fixture)?;
    assert_eq!(outcome.reason, CloseReason::IdleTimeout);
    let expected = Announced {
        reason: CloseReason::IdleTimeout,
        writes: STUCK_FRAME,
    };
    assert_eq!(fixture.announced.borrow().clone(), vec![expected]);
    assert_eq!(fixture.disk.writes.load(Ordering::SeqCst), STUCK_FRAME + 1);
    assert_eq!(fixture.calls.borrow().clone(), vec!["ended", "row"]);
    Ok(())
}


#[test]
fn a_refused_start_announces_recording_failed_once() -> TestResult {
    let refusals = [
        StartFault::Recorder(RecorderError::TooMany),
        StartFault::BudgetFull {
            used: OVER_BUDGET,
            budget: BUDGET,
        },
        StartFault::Files(FilesError::AlreadyRecorded),
    ];
    for refusal in refusals {
        let fixture = rig(vec![(STEP, input(b"never"))]);
        play_started(&fixture, Limits::default(), u64::MAX, Err(refusal))?;
        assert_eq!(announced(&fixture), vec![CloseReason::RecordingFailed]);
        assert_eq!(fixture.calls.borrow().clone(), vec!["ended", "audit", "bare"]);
    }
    Ok(())
}


fn failing_writes(from: usize) -> Plan {
    Plan {
        failing_writes: from..usize::MAX,
        ..Plan::default()
    }
}


#[test]
fn the_end_is_announced_exactly_once() -> TestResult {
    let close = || vec![(STEP, input(b"ls")), (STEP, BridgeEvent::BrowserClose)];
    let cases = [
        (close(), Plan::default(), CloseReason::UserClose, CloseReason::UserClose),
        (close(), failing_writes(0), CloseReason::RecordingFailed, CloseReason::RecordingFailed),
        (close(), failing_writes(1), CloseReason::RecordingFailed, CloseReason::RecordingFailed),
        (close(), failing_writes(STUCK_FRAME), CloseReason::UserClose, CloseReason::RecordingFailed),
        (
            vec![(STEP, BridgeEvent::BrowserDead)],
            Plan::default(),
            CloseReason::ChannelDead,
            CloseReason::ChannelDead,
        ),
        (
            vec![(IDLE, BridgeEvent::Tick)],
            Plan::default(),
            CloseReason::IdleTimeout,
            CloseReason::IdleTimeout,
        ),
        (
            vec![(MAX, BridgeEvent::Tick)],
            Plan::default(),
            CloseReason::MaxDuration,
            CloseReason::MaxDuration,
        ),
        (
            vec![(-IDLE, BridgeEvent::Tick)],
            Plan::default(),
            CloseReason::ClockSkew,
            CloseReason::ClockSkew,
        ),
        (
            vec![(STEP, output(&vec![b'a'; HOSTILE_LEN]))],
            Plan::default(),
            CloseReason::Oversized,
            CloseReason::Oversized,
        ),
        (
            vec![(STEP, BridgeEvent::AgentEnded(CloseReason::FrameError))],
            Plan::default(),
            CloseReason::FrameError,
            CloseReason::FrameError,
        ),
    ];
    for (events, plan, told, kept) in cases {
        let fixture = rig_with(events, plan);
        let outcome = play_default(&fixture)?;
        assert_eq!((announced(&fixture), outcome.reason), (vec![told], kept));
    }
    let capped = rig(vec![(0, BridgeEvent::Tick); QUEUED_TICKS]);
    play_session(&capped, Limits::default(), SMALL_CAP)?;
    assert_eq!(announced(&capped), vec![CloseReason::ChannelDead]);
    let unrecorded = rig(vec![(STEP, BridgeEvent::BrowserClose)]);
    unrecorded.close_failures.set(u32::MAX);
    assert_eq!(play_default(&unrecorded)?.row, RowClose::Unrecorded);
    assert_eq!(announced(&unrecorded), vec![CloseReason::UserClose]);
    Ok(())
}


#[test]
fn a_slow_announcement_only_moves_the_close_time_of_the_trailer_and_the_row() -> TestResult {
    let fixture = rig(vec![(STEP, BridgeEvent::AgentEnded(CloseReason::AgentExit))]);
    fixture.announcement_takes.set(MAX);
    let outcome = play_default(&fixture)?;
    assert_ended(&fixture, &outcome, CloseReason::AgentExit, "agent_exit")?;
    let closed_at = START + STEP + MAX;
    assert_eq!(recorded(&fixture)?.trailer.at, closed_at);
    assert_eq!(fixture.rows.borrow().first().map(|record| record.trailer.at), Some(closed_at));
    Ok(())
}


#[test]
fn a_panicking_announcement_leaves_no_trailer_and_an_open_row() -> TestResult {
    let fixture = rig(vec![(STEP, input(b"ls")), (STEP, BridgeEvent::BrowserClose)]);
    fixture.announcement_panics.set(true);
    assert!(catch_unwind(AssertUnwindSafe(|| play_default(&fixture))).is_err());
    wait_slots(&fixture.held, 0)?;
    assert_eq!(announced(&fixture), vec![CloseReason::UserClose]);
    assert_eq!(fixture.close_calls.get(), 0);
    assert_eq!(fixture.disk.writes.load(Ordering::SeqCst), STUCK_FRAME);
    assert!(recorded(&fixture).is_err());
    Ok(())
}


fn row(id: &str, opened_at: Seconds, closed_at: Option<Seconds>) -> SessionRow {
    SessionRow {
        session_id: id.to_owned(),
        requester: "alice".to_owned(),
        asset: "srv-1".to_owned(),
        ticket: "CHG-1".to_owned(),
        opened_at,
        closed_at,
        close_reason: closed_at.map(|_time| "user_close".to_owned()),
        recording_frames: None,
        recording_hash: None,
        recording_bytes: None,
        recording_partial_hash: None,
        recording_partial_bytes: None,
        recording_deleted_at: None,
    }
}


fn open(row: SessionRow, bounds: Option<(Seconds, Seconds)>) -> OpenRow {
    OpenRow {
        row,
        bounds: bounds.map(|(expires_at, max_seconds)| SignedBounds { expires_at, max_seconds }),
    }
}


#[test]
fn a_row_is_stale_strictly_past_its_own_signed_bounds() -> TestResult {
    let expires_at = START + STEP + SIGN_LIFETIME_SECONDS;
    for max_seconds in [1, LOWERED_MAX, EIGHT_HOURS, CEILING_SECONDS] {
        let signed = open(row("a", START, None), Some((expires_at, max_seconds)));
        let limit = expires_at + max_seconds + MAX_CLOCK_SKEW_SECONDS;
        assert!(!is_stale(&signed, limit), "{max_seconds}");
        assert!(is_stale(&signed, limit + 1), "{max_seconds}");
        let closed = open(row("b", START, Some(START + 1)), Some((expires_at, max_seconds)));
        assert!(!is_stale(&closed, limit + 1), "{max_seconds}");
    }
    Ok(())
}


#[test]
fn a_row_with_no_signed_order_waits_for_the_largest_bounds() -> TestResult {
    let unsigned = open(row("a", START, None), None);
    let configured = validate_policy(&ShellPolicy::default(), "policy")?;
    let policy_limit = START + i64::try_from(policy_of(&configured).max_duration_seconds)? + SIGN_LIFETIME_SECONDS + MAX_CLOCK_SKEW_SECONDS;
    assert!(!is_stale(&unsigned, policy_limit + 1));
    let limit = START + SIGN_LIFETIME_SECONDS + LARGEST_MAX + MAX_CLOCK_SKEW_SECONDS;
    assert!(!is_stale(&unsigned, limit));
    assert!(is_stale(&unsigned, limit + 1));
    Ok(())
}


#[test]
fn a_deadline_that_overflows_is_never_stale() -> TestResult {
    let late = |bounds| open(row("c", i64::MAX - 1, None), bounds);
    let last_fitting = i64::MAX - LOWERED_MAX - MAX_CLOCK_SKEW_SECONDS;
    assert!(!is_stale(&late(None), i64::MAX));
    assert!(!is_stale(&late(Some((i64::MAX, LOWERED_MAX))), i64::MAX));
    assert!(!is_stale(&late(Some((last_fitting + 1, LOWERED_MAX))), i64::MAX));
    assert!(is_stale(&late(Some((last_fitting - 1, LOWERED_MAX))), i64::MAX));
    Ok(())
}


#[test]
fn a_session_still_open_at_the_end_reads_as_channel_dead() -> TestResult {
    let open = SessionState::Open {
        opened_at: START,
        last_activity: START,
    };
    assert_eq!(reason_of(open), CloseReason::ChannelDead);
    assert_eq!(reason_of(SessionState::Closed(CloseReason::UserClose)), CloseReason::UserClose);
    Ok(())
}
