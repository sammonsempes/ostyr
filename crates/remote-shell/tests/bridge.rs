mod common;


use common::types::{TestError, TestResult};
use core_pg::scope::{tenant_scope, TenantScope};
use remote_shell::bridge::{close_stale, is_stale, reason_of, run_bridge, run_bridge_capped};
use remote_shell::bridge_model::{
    BridgeEvent, BridgeOutcome, Ends, PeerGone, RowClose, AUDIT_CLOSE_UNRECORDED, MAX_CLOSE_ATTEMPTS, MAX_TERMINAL_SIDE, NOTE_OVERSIZED,
};
use remote_shell::error::{PolicyError, StoreError};
use remote_shell::open::MAX_CLOCK_SKEW_SECONDS;
use remote_shell::policy::{validate_policy, ShellPolicy, ValidatedPolicy};
use remote_shell::recording::{read_recording, Direction, Header, Limits, Recording, MAX_FRAME_BYTES, MIN_FRAMES};
use remote_shell::session::{CloseReason, SessionState};
use remote_shell::sign::SIGN_LIFETIME_SECONDS;
use remote_shell::store_model::{Cell, CloseRecord, Param, SessionRow, Statement};
use remote_shell::types::{Row, Seconds};
use std::cell::{Cell as Counter, RefCell};
use std::collections::VecDeque;
use std::io::{self, Write};
use std::sync::LazyLock;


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


struct Disk<'rig> {
    rig: &'rig Rig,
}


impl Write for Disk<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if self.rig.writes_left.get() == 0 {
            Err(io::Error::other("disk"))
        } else {
            self.rig.writes_left.set(self.rig.writes_left.get() - 1);
            self.rig.bytes.borrow_mut().extend_from_slice(buffer);
            self.rig.log.borrow_mut().push("record".to_owned());
            Ok(buffer.len())
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


struct Rig {
    events: RefCell<VecDeque<(Seconds, BridgeEvent)>>,
    clock: Counter<Seconds>,
    bytes: RefCell<Vec<u8>>,
    log: RefCell<Vec<String>>,
    writes_left: Counter<usize>,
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
    assert!(*LOGGING);
    Rig {
        events: RefCell::new(events.into()),
        clock: Counter::new(START),
        bytes: RefCell::new(Vec::new()),
        log: RefCell::new(Vec::new()),
        writes_left: Counter::new(usize::MAX),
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


fn peer(rig: &Rig, side: &str, bytes: &[u8], store: &RefCell<Vec<Vec<u8>>>) -> Result<(), PeerGone> {
    rig.log.borrow_mut().push(format!("forward-{side}"));
    if rig.peers_down.get() {
        Err(PeerGone)
    } else {
        store.borrow_mut().push(bytes.to_vec());
        Ok(())
    }
}


fn play_session(rig: &Rig, limits: Limits, cap: u64) -> Result<BridgeOutcome, PolicyError> {
    let policy = policy()?;
    let mut next = || {
        let (delay, event) = rig.events.borrow_mut().pop_front().unwrap_or((ADVANCE_WHEN_EMPTY, BridgeEvent::Tick));
        rig.clock.set(rig.clock.get() + delay);
        event
    };
    let mut now = || rig.clock.get();
    let mut to_agent = |bytes: &[u8]| peer(rig, "agent", bytes, &rig.to_agent);
    let mut to_browser = |bytes: &[u8]| peer(rig, "browser", bytes, &rig.to_browser);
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
    let mut disk = Disk { rig };
    Ok(run_bridge_capped(&policy, &header(), limits, &mut disk, ends, cap))
}


fn play_default(rig: &Rig) -> Result<BridgeOutcome, TestError> {
    Ok(play_session(rig, Limits::default(), u64::MAX)?)
}


fn input(bytes: &[u8]) -> BridgeEvent {
    BridgeEvent::BrowserInput(bytes.to_vec())
}


fn output(bytes: &[u8]) -> BridgeEvent {
    BridgeEvent::AgentData(bytes.to_vec())
}


fn recorded(rig: &Rig) -> Result<Recording, TestError> {
    let bytes = rig.bytes.borrow().clone();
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
fn every_byte_is_recorded_before_it_is_forwarded_and_read_back_verbatim() -> TestResult {
    let fixture = rig(vec![
        (STEP, input(b"ls\n")),
        (STEP, output(ESCAPES)),
        (STEP, input(b"secret\n")),
        (STEP, BridgeEvent::BrowserClose),
    ]);
    let outcome = play_default(&fixture)?;
    let log = fixture.log.borrow().clone();
    let order: Vec<&str> = log.iter().map(String::as_str).collect();
    assert_eq!(
        order,
        [
            "record",
            "record",
            "forward-agent",
            "record",
            "forward-browser",
            "record",
            "forward-agent",
            "record"
        ]
    );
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
    assert_eq!(close.bytes, fixture.bytes.borrow().len() as u64);
    assert_eq!(close.frames, recording.frames.len() as u64 + FRAMING_FRAMES);
    assert_eq!(close.header, header());
    assert_eq!(close.trailer.seq, recording.trailer.seq);
    Ok(())
}


#[test]
fn a_failing_recording_write_forwards_nothing_and_ends_the_session() -> TestResult {
    let fixture = rig(vec![(STEP, input(b"first")), (STEP, input(b"second"))]);
    fixture.writes_left.set(WRITES_BEFORE_FAILURE);
    let outcome = play_default(&fixture)?;
    assert_eq!(outcome.reason, CloseReason::RecordingFailed);
    assert_eq!(fixture.to_agent.borrow().len(), 1);
    assert_eq!(fixture.to_agent.borrow().first().map(Vec::as_slice), Some(b"first".as_slice()));
    assert!(fixture.to_browser.borrow().is_empty());
    assert_eq!(fixture.bare.borrow().len(), 1);
    assert!(fixture.rows.borrow().is_empty());
    assert_eq!(outcome.final_hash, None);
    assert_eq!(outcome.row, RowClose::Closed { attempts: 1 });
    Ok(())
}


#[test]
fn a_header_that_cannot_be_written_ends_the_session_before_any_event() -> TestResult {
    let fixture = rig(vec![(STEP, input(b"never"))]);
    fixture.writes_left.set(0);
    let outcome = play_default(&fixture)?;
    assert_eq!(outcome.reason, CloseReason::RecordingFailed);
    assert_eq!(fixture.events.borrow().len(), 1);
    assert!(fixture.to_agent.borrow().is_empty());
    assert_eq!(fixture.bare.borrow().clone(), vec![(CloseReason::RecordingFailed, START)]);
    assert_eq!(fixture.close_calls.get(), 1);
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
    assert!(!fixture.bytes.borrow().is_empty());
    let bare = rig(vec![(STEP, BridgeEvent::BrowserClose)]);
    bare.writes_left.set(0);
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
    let mut sink = Vec::new();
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
    let outcome = run_bridge(&policy, &header(), Limits::default(), &mut sink, ends);
    assert_eq!(outcome.reason, CloseReason::UserClose);
    assert!(!sink.is_empty());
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
