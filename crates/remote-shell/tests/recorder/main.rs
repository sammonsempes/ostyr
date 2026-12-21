#[path = "../common/mod.rs"]
mod common;
#[path = "../common/gate.rs"]
mod gate;


use common::types::TestResult;
use gate::{new_gate, open_gate, wait_gate, Gate, HANG_GUARD};
use remote_shell::recorder::{recorder_finish, recorder_send, reserve_slot, start_recorder, start_recorder_with};
use remote_shell::recorder_model::{FinishReport, RecorderError, RecorderSlots, SendFault, WriteReport, MAX_RECORDER_THREADS};
use remote_shell::recording::{chain_close, chain_open, chain_push, Direction, Header, Limits};
use remote_shell::recording_cli::run_record_cli;
use remote_shell::types::{Job, SyncFn};
use std::io::{self, ErrorKind, Write};
use std::panic::resume_unwind;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;


const START: i64 = 1_000;


const CLOSE_AFTER: i64 = 2;


const TINY: Duration = Duration::from_millis(50);


const CAP: usize = 3;


const RACERS: usize = 12;


const POLLS: u32 = 3000;


const POLL_PAUSE: Duration = Duration::from_millis(10);


const MARKER: &str = "TYPED-PASSWORD-MARKER";


const GATEWAY_LIVE_SESSIONS: usize = 64;


const DOUBLE: usize = 2;


const FIVE_BYTES: u64 = 5;


const HEADER_BYTES: u64 = 2;


struct State {
    bytes: Mutex<Vec<u8>>,
    writes_left: AtomicUsize,
    write_gate: Option<Arc<Gate>>,
    flush_gate: Option<Arc<Gate>>,
    flush_fails: bool,
    error_text: &'static str,
}


struct File {
    state: Arc<State>,
}


impl Write for File {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if let Some(gate) = &self.state.write_gate {
            wait_gate(gate);
        }
        if self.state.writes_left.load(Ordering::SeqCst) == 0 {
            Err(io::Error::other(self.state.error_text))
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
        if self.state.flush_fails {
            Err(io::Error::other(self.state.error_text))
        } else {
            Ok(())
        }
    }
}


fn state(writes: usize, gates: (Option<Arc<Gate>>, Option<Arc<Gate>>), flush_fails: bool) -> Arc<State> {
    Arc::new(State {
        bytes: Mutex::new(Vec::new()),
        writes_left: AtomicUsize::new(writes),
        write_gate: gates.0,
        flush_gate: gates.1,
        flush_fails,
        error_text: MARKER,
    })
}


fn plain() -> Arc<State> {
    state(usize::MAX, (None, None), false)
}


fn slots(cap: usize) -> RecorderSlots {
    RecorderSlots {
        held: Arc::new(Mutex::new(0)),
        cap,
    }
}


fn held(slots: &RecorderSlots) -> usize {
    *slots.held.lock().unwrap_or_else(PoisonError::into_inner)
}


fn sync_ok() -> SyncFn {
    Box::new(|| Ok(()))
}


fn wait_held(slots: &RecorderSlots, expected: usize) -> TestResult {
    let reached = (0..POLLS).any(|_attempt| {
        let now = held(slots);
        if now != expected {
            thread::sleep(POLL_PAUSE);
        }
        now == expected
    });
    assert!(reached);
    Ok(())
}


fn drop_job(job: Job) -> io::Result<()> {
    drop(job);
    Ok(())
}


fn refuse_job(job: Job) -> io::Result<()> {
    drop(job);
    Err(io::Error::from(ErrorKind::WouldBlock))
}


fn start(slots: &RecorderSlots, state: &Arc<State>, capacity: usize) -> Result<remote_shell::recorder_model::Recorder, RecorderError> {
    start_recorder(slots, Box::new(File { state: state.clone() }), sync_ok(), capacity)
}


#[test]
fn the_thread_writes_every_frame_in_order_then_reports_the_byte_count() -> TestResult {
    let state = plain();
    let recorder = start(&slots(CAP), &state, CAP)?;
    recorder_send(&recorder, b"ab".to_vec(), HANG_GUARD)?;
    recorder_send(&recorder, b"cde".to_vec(), HANG_GUARD)?;
    let report = recorder_finish(recorder, HANG_GUARD);
    assert_eq!(
        report,
        FinishReport::Finished(WriteReport {
            bytes_written: FIVE_BYTES,
            error: None
        })
    );
    assert_eq!(state.bytes.lock().map_err(|_poison| "lock")?.clone(), b"abcde".to_vec());
    Ok(())
}


#[test]
fn the_first_write_error_is_latched_and_later_frames_are_drained_not_written() -> TestResult {
    let state = state(1, (None, None), false);
    let recorder = start(&slots(CAP), &state, 1)?;
    let sent = (0..RACERS).try_for_each(|_number| recorder_send(&recorder, b"xy".to_vec(), HANG_GUARD));
    assert_eq!(sent, Ok(()));
    let report = recorder_finish(recorder, HANG_GUARD);
    assert_eq!(
        report,
        FinishReport::Finished(WriteReport {
            bytes_written: HEADER_BYTES,
            error: Some(ErrorKind::Other)
        })
    );
    assert_eq!(state.bytes.lock().map_err(|_poison| "lock")?.len(), HEADER_BYTES as usize);
    Ok(())
}


#[test]
fn a_flush_error_and_a_sync_error_are_the_reported_error() -> TestResult {
    let flush = state(usize::MAX, (None, None), true);
    let report = recorder_finish(start(&slots(CAP), &flush, CAP)?, HANG_GUARD);
    assert_eq!(
        report,
        FinishReport::Finished(WriteReport {
            bytes_written: 0,
            error: Some(ErrorKind::Other)
        })
    );
    let sync: SyncFn = Box::new(|| Err(io::Error::from(ErrorKind::PermissionDenied)));
    let synced = start_recorder(&slots(CAP), Box::new(File { state: plain() }), sync, CAP)?;
    assert_eq!(
        recorder_finish(synced, HANG_GUARD),
        FinishReport::Finished(WriteReport {
            bytes_written: 0,
            error: Some(ErrorKind::PermissionDenied)
        })
    );
    Ok(())
}


#[test]
fn a_full_queue_is_a_timeout_and_a_gone_thread_is_disconnected() -> TestResult {
    let gate = new_gate();
    let blocked = state(usize::MAX, (Some(gate.clone()), None), false);
    let recorder = start(&slots(CAP), &blocked, 1)?;
    recorder_send(&recorder, b"1".to_vec(), HANG_GUARD)?;
    let filled = (0..CAP).map(|_number| recorder_send(&recorder, b"2".to_vec(), TINY)).collect::<Vec<_>>();
    assert!(filled.contains(&Err(SendFault::Timeout)));
    open_gate(&gate);
    drop(recorder);
    let gone = start_recorder_with(drop_job, &slots(CAP), Box::new(File { state: plain() }), sync_ok(), 1)?;
    assert_eq!(recorder_send(&gone, b"x".to_vec(), TINY), Err(SendFault::Disconnected));
    assert_eq!(recorder_finish(gone, TINY), FinishReport::Lost);
    Ok(())
}


#[test]
fn a_hung_flush_is_detached_and_the_slot_stays_counted_until_the_thread_returns() -> TestResult {
    let gate = new_gate();
    let hung = state(usize::MAX, (None, Some(gate.clone())), false);
    let pool = slots(CAP);
    let recorder = start(&pool, &hung, CAP)?;
    assert_eq!(recorder_finish(recorder, TINY), FinishReport::Detached);
    assert_eq!(held(&pool), 1);
    open_gate(&gate);
    wait_held(&pool, 0)
}


#[test]
fn the_slot_cap_is_exact_under_racing_starters_and_a_released_slot_is_reusable() -> TestResult {
    let pool = slots(CAP);
    let gate = new_gate();
    let hung = state(usize::MAX, (None, Some(gate.clone())), false);
    let results: Vec<Result<_, RecorderError>> = (0..RACERS)
        .map(|_number| {
            let racer_pool = pool.clone();
            let racer_file = hung.clone();
            thread::spawn(move || start(&racer_pool, &racer_file, 1))
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|handle| handle.join().map_err(|_panic| "join"))
        .collect::<Result<_, _>>()?;
    let (started, refused): (Vec<_>, Vec<_>) = results.into_iter().partition(Result::is_ok);
    assert_eq!(started.len(), CAP);
    assert!(refused.iter().all(|result| matches!(result, Err(RecorderError::TooMany))));
    assert_eq!(held(&pool), CAP);
    open_gate(&gate);
    started.into_iter().try_for_each(|recorder| recorder.map(drop))?;
    wait_held(&pool, 0)?;
    drop(start(&pool, &plain(), 1)?);
    Ok(())
}


#[test]
fn a_poisoned_lock_counts_as_full_and_a_guard_still_gives_its_slot_back() -> TestResult {
    let pool = slots(CAP);
    let guard = reserve_slot(&pool)?;
    let victim = pool.held.clone();
    let poisoner = thread::spawn(move || {
        let _held = victim.lock();
        resume_unwind(Box::new("poison"))
    });
    assert!(poisoner.join().is_err());
    assert!(matches!(reserve_slot(&pool), Err(RecorderError::TooMany)));
    drop(guard);
    assert_eq!(held(&pool), 0);
    Ok(())
}


#[test]
fn a_spawn_that_fails_is_an_error_never_a_panic_and_gives_the_slot_back() -> TestResult {
    let pool = slots(1);
    let refused = start_recorder_with(refuse_job, &pool, Box::new(File { state: plain() }), sync_ok(), 1);
    assert_eq!(refused.err(), Some(RecorderError::Spawn(ErrorKind::WouldBlock)));
    assert_eq!(held(&pool), 0);
    drop(start(&pool, &plain(), 1)?);
    Ok(())
}


#[test]
fn the_cap_covers_the_gateway_live_sessions_twice() -> TestResult {
    assert_eq!(MAX_RECORDER_THREADS, DOUBLE * GATEWAY_LIVE_SESSIONS);
    Ok(())
}


#[test]
fn no_frame_byte_reaches_an_error_or_a_report_text() -> TestResult {
    let failing = state(0, (None, None), true);
    let recorder = start(&slots(CAP), &failing, CAP)?;
    recorder_send(&recorder, MARKER.as_bytes().to_vec(), HANG_GUARD)?;
    let report = recorder_finish(recorder, HANG_GUARD);
    let texts = [
        format!("{report:?}"),
        format!("{:?}", RecorderError::Spawn(ErrorKind::Other)),
        format!("{}", RecorderError::TooMany),
        format!("{:?}{}", SendFault::Timeout, SendFault::Disconnected),
    ];
    assert!(texts.iter().all(|text| !text.contains(MARKER)));
    Ok(())
}


#[test]
fn a_recording_written_through_the_thread_to_a_real_file_verifies_with_the_cli() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("session.rec");
    let file = std::fs::File::create(&path)?;
    let original = file.try_clone()?;
    let sync: SyncFn = Box::new(move || original.sync_all());
    let recorder = start_recorder(&slots(CAP), Box::new(file), sync, CAP)?;
    let header = Header {
        session_id: "req-1".to_owned(),
        tenant: "tenant-a".to_owned(),
        requester: "alice".to_owned(),
        asset: "asset-1".to_owned(),
        ticket: "TICKET-1".to_owned(),
        opened_at: START,
    };
    let (mut chain, first) = chain_open(&header, Limits::default())?;
    recorder_send(&recorder, first, HANG_GUARD)?;
    recorder_send(&recorder, chain_push(&mut chain, Direction::In, b"ls\n", START + 1)?, HANG_GUARD)?;
    let (trailer, hash) = chain_close(&mut chain, "user_close", START + CLOSE_AFTER)?;
    recorder_send(&recorder, trailer, HANG_GUARD)?;
    let report = recorder_finish(recorder, HANG_GUARD);
    assert!(matches!(report, FinishReport::Finished(WriteReport { error: None, .. })));
    let mut shown = Vec::new();
    let args = vec!["verify".to_owned(), path.to_string_lossy().into_owned()];
    run_record_cli(&args, &mut io::empty(), &mut shown)?;
    assert!(String::from_utf8(shown)?.contains(&hash.iter().map(|byte| format!("{byte:02x}")).collect::<String>()));
    Ok(())
}
