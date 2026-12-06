#![cfg(unix)]
#[path = "binary_support/types.rs"]
mod types;


use core_config::heartbeat::{beat, HeartbeatState};
use detection::heartbeat::{pulse_due, pulse_once, real_now, retro_alive, Beating, Pulse, HEARTBEAT_PERIOD_MS};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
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
        retro_ended: ended,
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
    let first = pulse_once(Pulse::default(), &beating);
    assert_eq!((first.calls, first.last_ms, file.exists()), (FIRST_CALL, None, false));
    let second = pulse_once(first, &beating);
    assert_eq!((second.calls, second.last_ms), (SECOND_CALL, Some(START_MS)));
    assert_eq!(modified_millis(&file)?, u128::from(START_MS));
    clock.store(START_MS + HEARTBEAT_PERIOD_MS - 1, Ordering::SeqCst);
    let third = pulse_once(second, &beating);
    assert_eq!((third.calls, third.last_ms), (THIRD_CALL, Some(START_MS)));
    assert_eq!(modified_millis(&file)?, u128::from(START_MS));
    clock.store(START_MS + HEARTBEAT_PERIOD_MS, Ordering::SeqCst);
    let fourth = pulse_once(third, &beating);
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
    assert_eq!(pulse_once(due, &stopped).last_ms, None);
    assert!(!file.exists());
    ended.store(false, Ordering::SeqCst);
    assert!(retro_alive(&stopped));
    assert_eq!(pulse_once(due, &stopped).last_ms, Some(START_MS));
    assert!(file.exists());
    let silent = beating(None, &clock, None);
    assert!(retro_alive(&silent));
    assert_eq!(pulse_once(due, &silent).last_ms, None);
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
    let first = pulse_once(due, &failing);
    assert_eq!(first.state, HeartbeatState { failing: true, failures: 1 });
    clock.store(START_MS + HEARTBEAT_PERIOD_MS, Ordering::SeqCst);
    let second = pulse_once(first, &failing);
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
