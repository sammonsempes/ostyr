#![cfg(unix)]
#[path = "binary_support/types.rs"]
mod types;


use core_config::heartbeat::{beat, record_call, round_start, unreached_only, HeartbeatState, StoreName, Verdict, VerdictState};
use detection::heartbeat::{boundary, pulse_due, pulse_once, real_now, retro_alive, states_opened, Beating, Pulse, HEARTBEAT_PERIOD_MS};
use siem_ingest::heartbeat::{note, recording_fetch};
use siem_ingest::types::FetchFn;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::tempdir;
use types::{TestError, TestResult};


const START_MS: u64 = 7000;


const SECOND_CALL: u64 = 2;


const THIRD_CALL: u64 = 3;


const FIRST_CALL: u64 = 1;


fn beating(path: Option<PathBuf>, clock: &Arc<AtomicU64>, ended: Option<Arc<AtomicBool>>) -> Beating {
    let reading = Arc::clone(clock);
    Beating {
        path,
        now: Box::new(move || {
            let millis = reading.load(Ordering::SeqCst);
            (millis, UNIX_EPOCH + Duration::from_millis(millis))
        }),
        touch: beat,
        record: Arc::new(Mutex::new(round_start())),
        retro_ended: ended,
        unopened: Arc::default(),
    }
}


fn modified_millis(path: &Path) -> Result<u128, TestError> {
    Ok(fs::metadata(path)?.modified()?.duration_since(UNIX_EPOCH)?.as_millis())
}


#[test]
fn a_pulse_is_due_only_after_a_completed_cycle_and_a_full_period() -> TestResult {
    let fresh = Pulse::default();
    let started = Pulse { calls: FIRST_CALL, ..fresh };
    let running = Pulse { calls: SECOND_CALL, ..fresh };
    let touched = Pulse {
        calls: SECOND_CALL,
        last_ms: Some(START_MS),
        ..fresh
    };
    assert!(!pulse_due(fresh, START_MS));
    assert!(!pulse_due(started, START_MS));
    assert!(pulse_due(running, 0));
    assert!(!pulse_due(touched, START_MS + HEARTBEAT_PERIOD_MS - 1));
    assert!(pulse_due(touched, START_MS + HEARTBEAT_PERIOD_MS));
    assert!(!pulse_due(touched, 0));
    Ok(())
}


#[test]
fn a_due_pulse_touches_with_the_wall_time_and_a_pulse_not_due_leaves_the_file_alone() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("beat");
    let clock = Arc::new(AtomicU64::new(START_MS));
    let beating = beating(Some(file.clone()), &clock, None);
    let first = pulse_once(Pulse::default(), &beating, Verdict::Reached);
    assert_eq!((first.calls, first.last_ms, file.exists()), (FIRST_CALL, None, false));
    let second = pulse_once(first, &beating, Verdict::Reached);
    assert_eq!((second.calls, second.last_ms), (SECOND_CALL, Some(START_MS)));
    assert_eq!(modified_millis(&file)?, u128::from(START_MS));
    clock.store(START_MS + HEARTBEAT_PERIOD_MS - 1, Ordering::SeqCst);
    let third = pulse_once(second, &beating, Verdict::Reached);
    assert_eq!((third.calls, third.last_ms), (THIRD_CALL, Some(START_MS)));
    assert_eq!(modified_millis(&file)?, u128::from(START_MS));
    clock.store(START_MS + HEARTBEAT_PERIOD_MS, Ordering::SeqCst);
    let fourth = pulse_once(third, &beating, Verdict::Reached);
    assert_eq!(fourth.last_ms, Some(START_MS + HEARTBEAT_PERIOD_MS));
    assert_eq!(modified_millis(&file)?, u128::from(START_MS + HEARTBEAT_PERIOD_MS));
    Ok(())
}


#[test]
fn an_ended_retro_thread_or_no_file_means_no_touch() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("beat");
    let clock = Arc::new(AtomicU64::new(START_MS));
    let ended = Arc::new(AtomicBool::new(true));
    let stopped = beating(Some(file.clone()), &clock, Some(Arc::clone(&ended)));
    let due = Pulse {
        calls: SECOND_CALL,
        ..Pulse::default()
    };
    assert!(!retro_alive(&stopped));
    assert_eq!(pulse_once(due, &stopped, Verdict::Reached).last_ms, None);
    assert!(!file.exists());
    ended.store(false, Ordering::SeqCst);
    assert!(retro_alive(&stopped));
    assert_eq!(pulse_once(due, &stopped, Verdict::Reached).last_ms, Some(START_MS));
    assert!(file.exists());
    let silent = beating(None, &clock, None);
    assert!(retro_alive(&silent));
    assert_eq!(pulse_once(due, &silent, Verdict::Reached).last_ms, None);
    Ok(())
}


#[test]
fn one_tenant_whose_state_is_not_opened_means_no_touch_until_it_is() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("beat");
    let clock = Arc::new(AtomicU64::new(START_MS));
    let beating = beating(Some(file.clone()), &clock, None);
    let due = Pulse {
        calls: SECOND_CALL,
        ..Pulse::default()
    };
    beating.unopened.lock().map_err(|_| "poisoned")?.insert("a".to_owned());
    assert!(!states_opened(&beating));
    assert_eq!(pulse_once(due, &beating, Verdict::Reached).last_ms, None);
    assert!(!file.exists());
    beating.unopened.lock().map_err(|_| "poisoned")?.clear();
    assert!(states_opened(&beating));
    assert_eq!(pulse_once(due, &beating, Verdict::Reached).last_ms, Some(START_MS));
    assert!(file.exists());
    Ok(())
}


#[test]
fn a_failing_touch_is_counted_and_never_returned() -> TestResult {
    let dir = tempdir()?;
    let clock = Arc::new(AtomicU64::new(START_MS));
    let failing = beating(Some(dir.path().join("absent").join("beat")), &clock, None);
    let due = Pulse {
        calls: SECOND_CALL,
        ..Pulse::default()
    };
    let first = pulse_once(due, &failing, Verdict::Reached);
    assert_eq!(first.state, HeartbeatState { failing: true, failures: 1 });
    clock.store(START_MS + HEARTBEAT_PERIOD_MS, Ordering::SeqCst);
    let second = pulse_once(first, &failing, Verdict::Reached);
    assert_eq!(
        second.state,
        HeartbeatState {
            failing: true,
            failures: SECOND_CALL
        }
    );
    assert_eq!(second.last_ms, Some(START_MS + HEARTBEAT_PERIOD_MS));
    Ok(())
}


#[test]
fn the_real_clock_never_goes_back_and_reads_the_wall_time() -> TestResult {
    let (first, wall) = real_now();
    let (second, _later) = real_now();
    assert!(second >= first);
    assert!(wall > SystemTime::UNIX_EPOCH);
    Ok(())
}


const CYCLE_MS: u64 = 1000;


fn record_of(beating: &Beating) -> siem_ingest::types::SharedRecord {
    Arc::clone(&beating.record)
}


fn call(beating: &Beating, store: StoreName, ok: bool) -> TestResult {
    let mut guard = beating.record.lock().map_err(|_| "poisoned")?;
    record_call(&mut guard, store, ok);
    Ok(())
}


fn advance(clock: &Arc<AtomicU64>) -> u64 {
    clock.fetch_add(CYCLE_MS, Ordering::SeqCst) + CYCLE_MS
}


fn warmed(beating: &Beating) -> (Pulse, VerdictState) {
    boundary(Pulse::default(), VerdictState::default(), beating)
}


#[test]
fn a_failed_fetch_pauses_the_touch_naming_nats_and_one_ok_fetch_resumes_it() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("beat");
    let clock = Arc::new(AtomicU64::new(START_MS));
    let beating = beating(Some(file.clone()), &clock, None);
    let failing: Box<FetchFn> = Box::new(|_| Err("bus down".into()));
    let mut fetch_failed = recording_fetch(failing, record_of(&beating));
    let (warm_pulse, warm_verdicts) = warmed(&beating);
    assert_eq!(warm_verdicts.verdict, Verdict::Reached);
    assert!(fetch_failed(1).is_err());
    advance(&clock);
    let (down_pulse, down_verdicts) = boundary(warm_pulse, warm_verdicts, &beating);
    assert_eq!(down_verdicts.verdict, unreached_only(StoreName::Nats));
    assert!(!file.exists());
    assert_eq!(down_pulse.last_ms, None);
    let answering: Box<FetchFn> = Box::new(|_| Ok(Vec::new()));
    let mut fetch_empty = recording_fetch(answering, record_of(&beating));
    assert!(fetch_empty(1)?.is_empty());
    advance(&clock);
    let (up_pulse, up_verdicts) = boundary(down_pulse, down_verdicts, &beating);
    assert_eq!(up_verdicts.verdict, Verdict::Reached);
    assert_eq!(up_pulse.last_ms, Some(START_MS + CYCLE_MS * SECOND_CALL));
    assert!(file.exists());
    Ok(())
}


#[test]
fn a_round_that_answered_then_one_that_failed_is_unreached_because_the_record_is_reset() -> TestResult {
    let clock = Arc::new(AtomicU64::new(START_MS));
    let beating = beating(None, &clock, None);
    let (first_pulse, first_verdicts) = warmed(&beating);
    call(&beating, StoreName::Nats, true)?;
    let (second_pulse, second_verdicts) = boundary(first_pulse, first_verdicts, &beating);
    assert_eq!(second_verdicts.verdict, Verdict::Reached);
    call(&beating, StoreName::Nats, false)?;
    let (_third_pulse, third_verdicts) = boundary(second_pulse, second_verdicts, &beating);
    assert_eq!(third_verdicts.verdict, unreached_only(StoreName::Nats));
    Ok(())
}


#[test]
fn a_flagged_pg_stays_unreached_through_a_round_that_never_called_it_until_a_commit_answers() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("beat");
    let clock = Arc::new(AtomicU64::new(START_MS));
    let beating = beating(Some(file.clone()), &clock, None);
    let (warm_pulse, warm_verdicts) = warmed(&beating);
    call(&beating, StoreName::Nats, true)?;
    call(&beating, StoreName::Pg, false)?;
    let (flag_pulse, flag_verdicts) = boundary(warm_pulse, warm_verdicts, &beating);
    assert_eq!(flag_verdicts.verdict, unreached_only(StoreName::Pg));
    call(&beating, StoreName::Nats, true)?;
    advance(&clock);
    let (idle_pulse, idle_verdicts) = boundary(flag_pulse, flag_verdicts, &beating);
    assert_eq!(idle_verdicts.verdict, unreached_only(StoreName::Pg));
    assert!(!file.exists());
    call(&beating, StoreName::Pg, true)?;
    call(&beating, StoreName::Nats, true)?;
    advance(&clock);
    let (_done_pulse, done_verdicts) = boundary(idle_pulse, idle_verdicts, &beating);
    assert_eq!(done_verdicts.verdict, Verdict::Reached);
    assert!(file.exists());
    Ok(())
}


#[test]
fn a_reached_verdict_with_an_ended_retro_thread_never_touches() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("beat");
    let clock = Arc::new(AtomicU64::new(START_MS));
    let ended = Arc::new(AtomicBool::new(true));
    let beating = beating(Some(file.clone()), &clock, Some(ended));
    let (first_pulse, first_verdicts) = warmed(&beating);
    note(&beating.record, StoreName::Nats, &Ok::<(), ()>(()));
    let (second_pulse, second_verdicts) = boundary(first_pulse, first_verdicts, &beating);
    assert_eq!(second_verdicts.verdict, Verdict::Reached);
    assert_eq!(second_pulse.last_ms, None);
    assert!(!file.exists());
    Ok(())
}
