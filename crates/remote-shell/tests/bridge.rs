mod common;
#[path = "common/gate.rs"]
mod gate;


use common::types::{TestError, TestResult};
use core_pg::scope::{tenant_scope, TenantScope};
use gate::{new_gate, open_gate, wait_gate, Gate, HANG_GUARD};
use remote_shell::bridge::{close_stale, is_stale, production_recording, reason_of, run_bridge, run_bridge_capped};
use remote_shell::bridge_model::{
    BridgeEvent, BridgeOutcome, Ends, PeerGone, RecordingEnd, RowClose, AUDIT_CLOSE_UNRECORDED, MAX_CLOSE_ATTEMPTS, MAX_TERMINAL_SIDE, NOTE_OVERSIZED,
};
use remote_shell::error::{PolicyError, StoreError};
use remote_shell::open::MAX_CLOCK_SKEW_SECONDS;
use remote_shell::policy::{validate_policy, ShellPolicy, ValidatedPolicy};
use remote_shell::recorder::{start_recorder, start_recorder_with};
use remote_shell::recorder_model::{
    FinishReport, Recorder, RecorderError, RecorderSlots, WriteReport, RECORDER_FINISH_DEADLINE_SECONDS, RECORDER_SEND_DEADLINE_SECONDS,
};
use remote_shell::recording::{read_recording, Direction, Header, Limits, Recording, MAX_FRAME_BYTES, MIN_FRAMES};
use remote_shell::session::{CloseReason, SessionState};
use remote_shell::sign::SIGN_LIFETIME_SECONDS;
use remote_shell::store_model::{Cell, CloseRecord, Param, SessionRow, Statement};
use remote_shell::types::{FinishFn, Job, Row, Seconds, SyncFn};
use std::cell::{Cell as Counter, RefCell};
use std::collections::VecDeque;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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


const STALE_CLOSED: u32 = 2;


const COLS: u32 = 80;


const ROWS: u32 = 24;


const WRITES_BEFORE_FAILURE: usize = 2;


const FLOOD: usize = 50;


const FORWARDED_BEFORE_FINISH: usize = 2;


const PINNED_SEND_SECONDS: u64 = 5;


const PINNED_FINISH_SECONDS: u64 = 10;


const TWO_SECONDS: Seconds = 2;


const TINY_CAPACITY: usize = 2;


const SLOT_POLLS: u32 = 3000;


const SLOT_POLL_PAUSE: Duration = Duration::from_millis(10);


const REFUSED_RESIZES: u32 = 4;


const ESCAPES: &[u8] = b"\x1b[2J\x1b]0;title\x07\x1b[31mred";


const LIMIT: Seconds = MAX + SIGN_LIFETIME_SECONDS + MAX_CLOCK_SKEW_SECONDS;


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


struct DiskState {
    bytes: Mutex<Vec<u8>>,
    writes_left: AtomicUsize,
    write_gate: Option<Arc<Gate>>,
    entered: Arc<Gate>,
    flush_gate: Option<Arc<Gate>>,
    flush_fails: AtomicBool,
}


struct Disk {
    state: Arc<DiskState>,
}


impl Write for Disk {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        open_gate(&self.state.entered);
        if let Some(gate) = &self.state.write_gate {
            wait_gate(gate);
        }
        if self.state.writes_left.load(Ordering::SeqCst) == 0 {
            Err(io::Error::other("disk"))
        } else {
            self.state.writes_left.fetch_sub(1, Ordering::SeqCst);
            self.state.bytes.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(buffer);
            Ok(buffer.len())
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(gate) = &self.state.flush_gate {
            wait_gate(gate);
        }
        if self.state.flush_fails.load(Ordering::SeqCst) {
            Err(io::Error::other("flush"))
        } else {
            Ok(())
        }
    }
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
    bare: RefCell<Vec<(CloseReason, Seconds)>>,
    audits: RefCell<Vec<(String, String)>>,
    close_failures: Counter<u32>,
    close_calls: Counter<u32>,
    peers_down: Counter<bool>,
}


static LOGGING: LazyLock<bool> =
    LazyLock::new(|| tracing::subscriber::set_global_default(tracing_subscriber::fmt().with_writer(io::sink).finish()).is_ok());


fn rig(events: Vec<(Seconds, BridgeEvent)>) -> Rig {
    rig_with(events, (None, None))
}


fn rig_with(events: Vec<(Seconds, BridgeEvent)>, gates: (Option<Arc<Gate>>, Option<Arc<Gate>>)) -> Rig {
    assert!(*LOGGING);
    Rig {
        events: RefCell::new(events.into()),
        clock: Counter::new(START),
        disk: Arc::new(DiskState {
            bytes: Mutex::new(Vec::new()),
            writes_left: AtomicUsize::new(usize::MAX),
            write_gate: gates.0,
            entered: new_gate(),
            flush_gate: gates.1,
            flush_fails: AtomicBool::new(false),
        }),
        held: Arc::new(Mutex::new(0)),
        to_agent: RefCell::new(Vec::new()),
        to_browser: RefCell::new(Vec::new()),
        resizes: RefCell::new(Vec::new()),
        rows: RefCell::new(Vec::new()),
        bare: RefCell::new(Vec::new()),
        audits: RefCell::new(Vec::new()),
        close_failures: Counter::new(0),
        close_calls: Counter::new(0),
        peers_down: Counter::new(false),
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


const CAPACITY: usize = 64;


const TINY_DEADLINE: Duration = Duration::from_millis(50);


const SLOT_CAP: usize = 4;


fn sync_ok() -> SyncFn {
    Box::new(|| Ok(()))
}


fn recording_of(rig: &Rig, capacity: usize, deadlines: (Duration, Duration), sync: SyncFn) -> Result<RecordingEnd, RecorderError> {
    let slots = RecorderSlots {
        held: rig.held.clone(),
        cap: SLOT_CAP,
    };
    let disk = Disk { state: rig.disk.clone() };
    let recorder = start_recorder(&slots, Box::new(disk), sync, capacity)?;
    Ok(RecordingEnd {
        send_deadline: deadlines.0,
        finish_deadline: deadlines.1,
        ..production_recording(recorder)
    })
}


fn play_session(rig: &Rig, limits: Limits, cap: u64) -> Result<BridgeOutcome, TestError> {
    let started = recording_of(rig, CAPACITY, (HANG_GUARD, HANG_GUARD), sync_ok());
    play_started(rig, limits, cap, started)
}


fn play_started(rig: &Rig, limits: Limits, cap: u64, started: Result<RecordingEnd, RecorderError>) -> Result<BridgeOutcome, TestError> {
    let policy = policy()?;
    let mut next = || {
        if rig.disk.write_gate.is_some() {
            wait_gate(&rig.disk.entered);
        }
        let (delay, event) = rig.events.borrow_mut().pop_front().unwrap_or((ADVANCE_WHEN_EMPTY, BridgeEvent::Tick));
        rig.clock.set(rig.clock.get() + delay);
        event
    };
    let mut now = || rig.clock.get();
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
        rig.rows.borrow_mut().push(record.clone());
        closed(rig)
    };
    let mut close_bare = |reason: CloseReason, at: Seconds| {
        rig.bare.borrow_mut().push((reason, at));
        closed(rig)
    };
    let mut audit = |action: &str, session: &str| rig.audits.borrow_mut().push((action.to_owned(), session.to_owned()));
    let ends = Ends {
        next_event: &mut next,
        now: &mut now,
        to_agent: &mut to_agent,
        to_browser: &mut to_browser,
        resize: &mut resize,
        close_row: &mut close_row,
        close_bare: &mut close_bare,
        audit: &mut audit,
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


fn disk_bytes(rig: &Rig) -> Vec<u8> {
    rig.disk.bytes.lock().unwrap_or_else(PoisonError::into_inner).clone()
}


fn recorded(rig: &Rig) -> Result<Recording, TestError> {
    let bytes = disk_bytes(rig);
    Ok(read_recording(&mut bytes.as_slice(), &Limits::default())?)
}


#[test]
fn every_end_reason_closes_the_session_once_with_its_token() -> TestResult {
    let cases: Vec<(Vec<(Seconds, BridgeEvent)>, CloseReason)> = vec![
        (vec![(STEP, BridgeEvent::BrowserClose)], CloseReason::UserClose),
        (vec![(STEP, BridgeEvent::AgentEnded)], CloseReason::UserClose),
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
    assert_eq!(close.bytes, disk_bytes(&fixture).len() as u64);
    assert_eq!(close.frames, recording.frames.len() as u64 + FRAMING_FRAMES);
    assert_eq!(close.header, header());
    assert_eq!(close.trailer.seq, recording.trailer.seq);
    assert!(!outcome.recorder_detached);
    Ok(())
}


#[test]
fn a_write_error_is_found_at_the_end_and_the_row_closes_without_a_hash() -> TestResult {
    let fixture = rig(vec![(STEP, input(b"first")), (STEP, input(b"second"))]);
    fixture.disk.writes_left.store(WRITES_BEFORE_FAILURE, Ordering::SeqCst);
    let outcome = play_default(&fixture)?;
    assert_eq!(outcome.reason, CloseReason::RecordingFailed);
    assert_eq!(fixture.to_agent.borrow().len(), FORWARDED_BEFORE_FINISH);
    assert_eq!(fixture.bare.borrow().len(), 1);
    assert!(fixture.rows.borrow().is_empty());
    assert_eq!(outcome.final_hash, None);
    assert_eq!(outcome.row, RowClose::Closed { attempts: 1 });
    assert!(!outcome.recorder_detached);
    Ok(())
}


#[test]
fn a_dead_file_never_blocks_the_sender_because_the_thread_keeps_draining() -> TestResult {
    let hostile = (0..FLOOD).map(|_number| (TWO_SECONDS, input(b"x"))).collect();
    let fixture = rig(hostile);
    fixture.disk.writes_left.store(1, Ordering::SeqCst);
    let started = recording_of(&fixture, TINY_CAPACITY, (HANG_GUARD, HANG_GUARD), sync_ok());
    let outcome = play_started(&fixture, Limits::default(), u64::MAX, started)?;
    assert_eq!(fixture.to_agent.borrow().len(), FLOOD);
    assert_eq!(outcome.reason, CloseReason::RecordingFailed);
    assert!(fixture.rows.borrow().is_empty());
    assert_eq!(outcome.final_hash, None);
    Ok(())
}


#[test]
fn a_header_the_disk_refuses_closes_the_row_without_a_recording() -> TestResult {
    let fixture = rig(vec![(STEP, BridgeEvent::BrowserClose)]);
    fixture.disk.writes_left.store(0, Ordering::SeqCst);
    let outcome = play_default(&fixture)?;
    assert_eq!(outcome.reason, CloseReason::RecordingFailed);
    assert_eq!(fixture.bare.borrow().len(), 1);
    assert!(fixture.rows.borrow().is_empty());
    assert_eq!(outcome.final_hash, None);
    Ok(())
}


#[test]
fn a_blocked_disk_ends_the_session_at_the_deadline_and_forwards_nothing_more() -> TestResult {
    let gate = new_gate();
    let flood = (0..FLOOD).map(|_number| (TWO_SECONDS, input(b"x"))).collect();
    let fixture = rig_with(flood, (Some(gate.clone()), None));
    let started = recording_of(&fixture, 1, (TINY_DEADLINE, HANG_GUARD), sync_ok());
    let outcome = play_started(&fixture, Limits::default(), u64::MAX, started)?;
    assert_eq!(outcome.reason, CloseReason::RecordingFailed);
    assert_eq!(fixture.to_agent.borrow().len(), 1);
    assert_eq!(fixture.bare.borrow().len(), 1);
    assert!(fixture.rows.borrow().is_empty());
    assert_eq!(*fixture.held.lock().map_err(|_poison| "lock")?, 1);
    open_gate(&gate);
    wait_slots(&fixture.held, 0)
}


fn wait_slots(held: &Mutex<usize>, expected: usize) -> TestResult {
    let reached = (0..SLOT_POLLS).any(|_attempt| {
        let now = *held.lock().unwrap_or_else(PoisonError::into_inner);
        if now != expected {
            std::thread::sleep(SLOT_POLL_PAUSE);
        }
        now == expected
    });
    assert!(reached);
    Ok(())
}


#[test]
fn a_trailer_the_full_queue_cannot_take_closes_the_row_without_a_hash() -> TestResult {
    let gate = new_gate();
    let fixture = rig_with(vec![(STEP, input(b"ls")), (STEP, BridgeEvent::BrowserClose)], (Some(gate.clone()), None));
    let started = recording_of(&fixture, 1, (TINY_DEADLINE, HANG_GUARD), sync_ok());
    let outcome = play_started(&fixture, Limits::default(), u64::MAX, started)?;
    assert_eq!(outcome.reason, CloseReason::RecordingFailed);
    assert_eq!(outcome.final_hash, None);
    assert!(!outcome.recorder_detached);
    assert_eq!(fixture.to_agent.borrow().len(), 1);
    assert!(fixture.rows.borrow().is_empty());
    assert_eq!(fixture.bare.borrow().len(), 1);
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
    assert_eq!(fixture.bare.borrow().len(), 1);
    Ok(())
}


#[test]
fn a_disk_that_hangs_at_the_flush_detaches_the_thread_and_keeps_its_slot() -> TestResult {
    let gate = new_gate();
    let fixture = rig_with(vec![(STEP, input(b"ls")), (STEP, BridgeEvent::BrowserClose)], (None, Some(gate.clone())));
    let started = recording_of(&fixture, CAPACITY, (HANG_GUARD, TINY_DEADLINE), sync_ok());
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
    let fixture = rig(vec![
        (STEP, BridgeEvent::BrowserResize { cols: 0, rows: ROWS }),
        (STEP, input(b"ls")),
        (STEP, BridgeEvent::BrowserClose),
    ]);
    fixture.disk.flush_fails.store(true, Ordering::SeqCst);
    let outcome = play_default(&fixture)?;
    assert_eq!(outcome.reason, CloseReason::RecordingFailed);
    assert_eq!(outcome.resizes_refused, 1);
    assert_eq!(outcome.frames, FRAMING_FRAMES + 1);
    assert_eq!(outcome.bytes, disk_bytes(&fixture).len() as u64);
    assert!(outcome.bytes > 0);
    Ok(())
}


#[test]
fn a_flush_or_sync_error_closes_the_row_without_a_hash() -> TestResult {
    let flush = rig(vec![(STEP, BridgeEvent::BrowserClose)]);
    flush.disk.flush_fails.store(true, Ordering::SeqCst);
    let flushed = play_default(&flush)?;
    assert_eq!((flushed.reason, flushed.final_hash), (CloseReason::RecordingFailed, None));
    let sync = rig(vec![(STEP, BridgeEvent::BrowserClose)]);
    let started = recording_of(&sync, CAPACITY, (HANG_GUARD, HANG_GUARD), Box::new(|| Err(io::Error::other("sync"))));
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
        let started = recording_of(&fixture, CAPACITY, (HANG_GUARD, HANG_GUARD), sync_ok()).map(|recording| RecordingEnd { finish, ..recording });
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
    let recorder = start_recorder_with(drop_job, &slots, Box::new(Disk { state: fixture.disk.clone() }), sync_ok(), CAPACITY)?;
    let outcome = play_started(&fixture, Limits::default(), u64::MAX, Ok(production_recording(recorder)))?;
    assert_eq!(outcome.reason, CloseReason::RecordingFailed);
    assert_eq!(fixture.events.borrow().len(), 1);
    assert!(fixture.to_agent.borrow().is_empty());
    assert_eq!(fixture.bare.borrow().len(), 1);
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
    let refused = start_recorder(&slots, Box::new(Disk { state: fixture.disk.clone() }), sync_ok(), CAPACITY).map(production_recording);
    assert_eq!(refused.as_ref().err(), Some(&RecorderError::TooMany));
    let outcome = play_started(&fixture, Limits::default(), u64::MAX, refused)?;
    assert_eq!(outcome.reason, CloseReason::RecordingFailed);
    assert_eq!(fixture.events.borrow().len(), 1);
    assert!(fixture.to_agent.borrow().is_empty());
    assert_eq!(fixture.bare.borrow().len(), 1);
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
        let started = recording_of(&fixture, CAPACITY, (HANG_GUARD, HANG_GUARD), sync_ok());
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
        let mut close_bare = |_reason: CloseReason, _at: Seconds| Ok(());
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
    assert_eq!(fixture.bare.borrow().len(), 1);
    assert_eq!(outcome.final_hash, None);
    assert_eq!(outcome.frames, MIN_FRAMES);
    Ok(())
}


#[test]
fn an_oversized_message_from_either_side_ends_the_session_and_is_never_recorded_or_forwarded() -> TestResult {
    for hostile in [input(&vec![b'a'; HOSTILE_LEN]), output(&vec![b'a'; HOSTILE_LEN])] {
        let fixture = rig(vec![(STEP, hostile)]);
        let outcome = play_default(&fixture)?;
        assert_eq!(outcome.reason, CloseReason::ChannelDead);
        assert_eq!(outcome.trailer_reason, NOTE_OVERSIZED);
        assert!(fixture.to_agent.borrow().is_empty() && fixture.to_browser.borrow().is_empty());
        assert!(recorded(&fixture)?.frames.is_empty());
        assert_eq!(recorded(&fixture)?.trailer.reason, NOTE_OVERSIZED);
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
    assert!(!disk_bytes(&fixture).is_empty());
    let bare = rig(vec![(STEP, BridgeEvent::BrowserClose)]);
    bare.disk.writes_left.store(0, Ordering::SeqCst);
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
    let recorder = start_recorder(&slots, Box::new(Disk { state: fixture.disk.clone() }), sync_ok(), CAPACITY)?;
    let started = production_recording(recorder);
    assert_eq!(started.send_deadline, Duration::from_secs(RECORDER_SEND_DEADLINE_SECONDS));
    assert_eq!(started.finish_deadline, Duration::from_secs(RECORDER_FINISH_DEADLINE_SECONDS));
    assert_eq!(
        (RECORDER_SEND_DEADLINE_SECONDS, RECORDER_FINISH_DEADLINE_SECONDS),
        (PINNED_SEND_SECONDS, PINNED_FINISH_SECONDS)
    );
    let mut next = || BridgeEvent::BrowserClose;
    let mut now = || START;
    let mut agent = |_bytes: &[u8]| Ok(());
    let mut browser = |_bytes: &[u8]| Ok(());
    let mut resize = |_cols: u32, _rows: u32| Ok(());
    let mut close_row = |_record: &CloseRecord| Ok(());
    let mut close_bare = |_reason: CloseReason, _at: Seconds| Ok(());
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
    };
    let outcome = run_bridge(&policy, &header(), Limits::default(), Ok(started), ends);
    assert_eq!(outcome.reason, CloseReason::UserClose);
    assert!(!disk_bytes(&fixture).is_empty());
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
    }
}


#[test]
fn a_row_is_stale_only_when_open_and_strictly_past_its_longest_life() -> TestResult {
    let policy = policy()?;
    let open = row("a", START, None);
    assert!(!is_stale(&open, &policy, START + LIMIT));
    assert!(is_stale(&open, &policy, START + LIMIT + 1));
    assert!(!is_stale(&row("b", START, Some(START + 1)), &policy, START + LIMIT * TWICE));
    assert!(!is_stale(&row("c", i64::MAX - 1, None), &policy, i64::MAX));
    Ok(())
}


fn id_of(statement: &Statement) -> String {
    match statement.params.first() {
        Some(Param::Text(id)) => id.clone(),
        _other => String::new(),
    }
}


#[tokio::test]
async fn the_sweep_closes_each_stale_row_once_abandoned_and_never_a_live_one() -> TestResult {
    let policy = policy()?;
    let scope: TenantScope = tenant_scope(TENANT)?;
    let calls: RefCell<Vec<String>> = RefCell::new(Vec::new());
    let now = START + LIMIT + 1;
    let rows = vec![
        row("stale-1", START, None),
        row("live", now - 1, None),
        row("done", START, Some(START + 1)),
        row("stale-2", START, None),
        row("stale-3", START, None),
        row("stale-4", START, None),
    ];
    let mut exec = |_scope: &TenantScope, statement: Statement| {
        let id = id_of(&statement);
        calls.borrow_mut().push(id.clone());
        let answer: Result<Vec<Row>, StoreError> = match id.as_str() {
            "stale-3" => Ok(Vec::new()),
            "stale-4" => Err(StoreError::BadCursor),
            _other => Ok(vec![vec![Cell::Text(id)]]),
        };
        std::future::ready(answer)
    };
    let sweep = close_stale(&mut exec, &scope, &rows, &policy, now).await;
    assert_eq!((sweep.closed, sweep.already_closed, sweep.failed), (STALE_CLOSED, 1, 1));
    assert_eq!(calls.borrow().clone(), vec!["stale-1", "stale-2", "stale-3", "stale-4"]);
    let again = close_stale(&mut exec, &scope, &[], &policy, now).await;
    assert_eq!((again.closed, again.already_closed, again.failed), (0, 0, 0));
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
