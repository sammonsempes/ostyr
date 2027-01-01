#[path = "../common/mod.rs"]
mod common;
#[path = "../common/disk.rs"]
mod disk;
#[path = "../common/gate.rs"]
mod gate;


use common::types::TestResult;
use disk::{disk_with, stored, Disk, DiskState, Plan};
use gate::{new_gate, open_gate, wait_gate, Gate, HANG_GUARD};
use remote_shell::recorder::{recorder_finish, recorder_send, reserve_slot, start_recorder, start_recorder_with};
use remote_shell::recorder_model::{
    FinishReport, Recorder, RecorderError, RecorderSlots, SendFault, WriteReport, MAX_RECORDER_THREADS, RECORDER_CHANNEL_FRAMES,
};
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


const FRAMES: usize = 2;


/// Opens `entered` when it is dropped, then blocks until `release` opens: a close that hangs.
struct HungDrop {
    entered: Arc<Gate>,
    release: Arc<Gate>,
}


impl Drop for HungDrop {
    fn drop(&mut self) {
        open_gate(&self.entered);
        wait_gate(&self.release);
    }
}


impl Write for HungDrop {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


struct Panics;


impl Write for Panics {
    fn write(&mut self, _buffer: &[u8]) -> io::Result<usize> {
        resume_unwind(Box::new("disk"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn file(state: &Arc<DiskState>) -> Box<dyn Write + Send> {
    Box::new(Disk {
        state: state.clone(),
        error_text: MARKER,
    })
}


fn plain() -> Arc<DiskState> {
    disk_with(Plan::default())
}


fn finished(bytes_written: u64, error: Option<ErrorKind>) -> FinishReport {
    FinishReport::Finished(WriteReport { bytes_written, error })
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


fn start(slots: &RecorderSlots, state: &Arc<DiskState>, capacity: usize) -> Result<Recorder, RecorderError> {
    start_recorder(slots, file(state), sync_ok(), capacity)
}


fn counted_sync(calls: &Arc<AtomicUsize>) -> SyncFn {
    let counter = calls.clone();
    Box::new(move || {
        counter.fetch_add(1, Ordering::SeqCst);
        Ok(())
    })
}


#[test]
fn the_thread_stores_every_frame_in_order_then_syncs_once_and_reports_the_byte_count() -> TestResult {
    let state = plain();
    let syncs = Arc::new(AtomicUsize::new(0));
    let recorder = start_recorder(&slots(CAP), file(&state), counted_sync(&syncs), CAP)?;
    recorder_send(&recorder, b"ab".to_vec(), HANG_GUARD)?;
    assert_eq!((stored(&state), state.flushes.load(Ordering::SeqCst)), (b"ab".to_vec(), 1));
    recorder_send(&recorder, b"cde".to_vec(), HANG_GUARD)?;
    assert_eq!((stored(&state), state.flushes.load(Ordering::SeqCst)), (b"abcde".to_vec(), FRAMES));
    assert_eq!(syncs.load(Ordering::SeqCst), 0);
    assert_eq!(recorder_finish(recorder, HANG_GUARD), finished(FIVE_BYTES, None));
    assert_eq!(state.flushes.load(Ordering::SeqCst), FRAMES + 1);
    assert_eq!(syncs.load(Ordering::SeqCst), 1);
    Ok(())
}


#[test]
fn a_disk_that_fails_once_then_recovers_is_never_written_flushed_or_synced_again() -> TestResult {
    let state = disk_with(Plan {
        failing_writes: 0..1,
        ..Plan::default()
    });
    let syncs = Arc::new(AtomicUsize::new(0));
    let recorder = start_recorder(&slots(CAP), file(&state), counted_sync(&syncs), 1)?;
    assert_eq!(
        recorder_send(&recorder, b"xy".to_vec(), HANG_GUARD),
        Err(SendFault::Write(ErrorKind::Other))
    );
    assert_eq!(recorder_send(&recorder, b"xy".to_vec(), HANG_GUARD), Err(SendFault::Disconnected));
    assert_eq!(recorder_finish(recorder, HANG_GUARD), finished(0, Some(ErrorKind::Other)));
    assert!(stored(&state).is_empty());
    assert_eq!(state.writes.load(Ordering::SeqCst), 1);
    assert_eq!(state.flushes.load(Ordering::SeqCst), 0);
    assert_eq!(syncs.load(Ordering::SeqCst), 0);
    Ok(())
}


#[test]
fn a_frame_whose_flush_fails_is_not_stored_and_stops_the_thread() -> TestResult {
    let state = disk_with(Plan {
        failing_flushes: 0..1,
        ..Plan::default()
    });
    let recorder = start(&slots(CAP), &state, 1)?;
    assert_eq!(
        recorder_send(&recorder, b"xy".to_vec(), HANG_GUARD),
        Err(SendFault::Write(ErrorKind::Other))
    );
    assert_eq!(recorder_send(&recorder, b"xy".to_vec(), HANG_GUARD), Err(SendFault::Disconnected));
    assert_eq!(recorder_finish(recorder, HANG_GUARD), finished(0, Some(ErrorKind::Other)));
    assert_eq!(state.writes.load(Ordering::SeqCst), 1);
    Ok(())
}


#[test]
fn a_late_answer_is_never_taken_for_the_answer_to_the_next_frame() -> TestResult {
    let gate = new_gate();
    let state = disk_with(Plan {
        failing_writes: 1..FRAMES,
        blocked_write: Some((0, gate.clone())),
        ..Plan::default()
    });
    let recorder = start(&slots(CAP), &state, 1)?;
    assert_eq!(recorder_send(&recorder, b"A".to_vec(), TINY), Err(SendFault::Timeout));
    open_gate(&gate);
    assert_eq!(
        recorder_send(&recorder, b"B".to_vec(), HANG_GUARD),
        Err(SendFault::Write(ErrorKind::Other))
    );
    assert_eq!(recorder_finish(recorder, HANG_GUARD), finished(1, Some(ErrorKind::Other)));
    assert_eq!(stored(&state), b"A".to_vec());
    Ok(())
}


#[test]
fn a_flush_error_and_a_sync_error_are_the_reported_error() -> TestResult {
    let flush = disk_with(Plan {
        failing_flushes: 0..1,
        ..Plan::default()
    });
    assert_eq!(
        recorder_finish(start(&slots(CAP), &flush, CAP)?, HANG_GUARD),
        finished(0, Some(ErrorKind::Other))
    );
    let sync: SyncFn = Box::new(|| Err(io::Error::from(ErrorKind::PermissionDenied)));
    let synced = start_recorder(&slots(CAP), file(&plain()), sync, CAP)?;
    assert_eq!(recorder_finish(synced, HANG_GUARD), finished(0, Some(ErrorKind::PermissionDenied)));
    Ok(())
}


#[test]
fn a_blocked_write_or_a_full_queue_is_a_timeout_and_a_gone_thread_is_disconnected() -> TestResult {
    let gate = new_gate();
    let blocked = disk_with(Plan {
        blocked_write: Some((0, gate.clone())),
        ..Plan::default()
    });
    let recorder = start(&slots(CAP), &blocked, 1)?;
    let refused = (0..CAP).map(|_number| recorder_send(&recorder, b"1".to_vec(), TINY)).collect::<Vec<_>>();
    assert_eq!(refused, vec![Err(SendFault::Timeout); CAP]);
    assert!(stored(&blocked).is_empty());
    open_gate(&gate);
    drop(recorder);
    let gone = start_recorder_with(drop_job, &slots(CAP), file(&plain()), sync_ok(), 1)?;
    assert_eq!(recorder_send(&gone, b"x".to_vec(), HANG_GUARD), Err(SendFault::Disconnected));
    assert_eq!(recorder_finish(gone, HANG_GUARD), FinishReport::Lost);
    Ok(())
}


#[test]
fn a_thread_that_dies_during_a_write_is_disconnected_and_gives_its_slot_back() -> TestResult {
    let pool = slots(1);
    let recorder = start_recorder(&pool, Box::new(Panics), sync_ok(), 1)?;
    assert_eq!(recorder_send(&recorder, b"x".to_vec(), HANG_GUARD), Err(SendFault::Disconnected));
    assert_eq!(recorder_finish(recorder, HANG_GUARD), FinishReport::Lost);
    wait_held(&pool, 0)
}


#[test]
fn a_hung_flush_is_detached_and_the_slot_stays_counted_until_the_thread_returns() -> TestResult {
    let gate = new_gate();
    let hung = disk_with(Plan {
        blocked_flush: Some((0, gate.clone())),
        ..Plan::default()
    });
    let pool = slots(CAP);
    let recorder = start(&pool, &hung, CAP)?;
    assert_eq!(recorder_finish(recorder, TINY), FinishReport::Detached);
    assert_eq!(held(&pool), 1);
    open_gate(&gate);
    wait_held(&pool, 0)
}


#[test]
fn a_file_close_that_hangs_keeps_the_slot_until_it_returns() -> TestResult {
    let (entered, release) = (new_gate(), new_gate());
    let pool = slots(1);
    let hung = HungDrop {
        entered: entered.clone(),
        release: release.clone(),
    };
    let recorder = start_recorder(&pool, Box::new(hung), sync_ok(), 1)?;
    recorder_send(&recorder, b"x".to_vec(), HANG_GUARD)?;
    assert_eq!(recorder_finish(recorder, TINY), FinishReport::Detached);
    assert!(wait_gate(&entered));
    assert_eq!(held(&pool), 1);
    assert_eq!(start(&pool, &plain(), 1).err(), Some(RecorderError::TooMany));
    open_gate(&release);
    wait_held(&pool, 0)
}


#[test]
fn a_sync_hook_whose_drop_hangs_after_a_write_error_keeps_the_slot() -> TestResult {
    let (entered, release) = (new_gate(), new_gate());
    let pool = slots(1);
    let hung = HungDrop {
        entered: entered.clone(),
        release: release.clone(),
    };
    let sync: SyncFn = Box::new(move || {
        drop(hung);
        Ok(())
    });
    let dead = disk_with(Plan {
        failing_writes: 0..1,
        ..Plan::default()
    });
    let recorder = start_recorder(&pool, file(&dead), sync, 1)?;
    assert_eq!(
        recorder_send(&recorder, b"x".to_vec(), HANG_GUARD),
        Err(SendFault::Write(ErrorKind::Other))
    );
    assert!(wait_gate(&entered));
    assert_eq!(held(&pool), 1);
    open_gate(&release);
    assert_eq!(recorder_finish(recorder, HANG_GUARD), finished(0, Some(ErrorKind::Other)));
    wait_held(&pool, 0)
}


#[test]
fn the_slot_cap_is_exact_under_racing_starters_and_a_released_slot_is_reusable() -> TestResult {
    let pool = slots(CAP);
    let idle = plain();
    let results: Vec<Result<_, RecorderError>> = (0..RACERS)
        .map(|_number| {
            let racer_pool = pool.clone();
            let racer_file = idle.clone();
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
    let refused = start_recorder_with(refuse_job, &pool, file(&plain()), sync_ok(), 1);
    assert_eq!(refused.err(), Some(RecorderError::Spawn(ErrorKind::WouldBlock)));
    assert_eq!(held(&pool), 0);
    drop(start(&pool, &plain(), 1)?);
    Ok(())
}


#[test]
fn the_cap_covers_the_gateway_live_sessions_twice_with_one_frame_each() -> TestResult {
    assert_eq!(MAX_RECORDER_THREADS, DOUBLE * GATEWAY_LIVE_SESSIONS);
    assert_eq!(RECORDER_CHANNEL_FRAMES, 1);
    Ok(())
}


#[test]
fn no_frame_byte_reaches_an_error_or_a_report_text() -> TestResult {
    let failing = disk_with(Plan {
        failing_writes: 0..1,
        ..Plan::default()
    });
    let recorder = start(&slots(CAP), &failing, CAP)?;
    let fault = recorder_send(&recorder, MARKER.as_bytes().to_vec(), HANG_GUARD).err().ok_or("fault")?;
    assert_eq!(fault, SendFault::Write(ErrorKind::Other));
    let report = recorder_finish(recorder, HANG_GUARD);
    let texts = [
        format!("{report:?}"),
        format!("{:?}", RecorderError::Spawn(ErrorKind::Other)),
        format!("{}", RecorderError::TooMany),
        format!("{:?}{}", SendFault::Timeout, SendFault::Disconnected),
        format!("{fault:?}{fault}"),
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
