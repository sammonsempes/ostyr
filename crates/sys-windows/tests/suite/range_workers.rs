use crate::ranges::V4_RANGE;
use crate::types::TestResult;
use std::sync::mpsc::{channel, Receiver};
use std::time::Duration;
use sys_windows::deadline::spawn_thread;
use sys_windows::isolation_types::{IsolationError, PortRangeFault};
use sys_windows::range_workers::*;
use sys_windows::types::{RangeWorkers, SettingRow};


const HANG_GUARD: Duration = Duration::from_secs(60);


const SHORT: Duration = Duration::from_millis(50);


const POLL_ATTEMPTS: usize = 20_000;


const POLL_PAUSE: Duration = Duration::from_millis(1);


const CAP: usize = 2;


const DEADLINE_SECONDS: u64 = 10;


const START: u32 = 49_152;


const COUNT: u32 = 16_384;


fn refusing_spawn(_job: Box<dyn FnOnce() + Send>) -> std::io::Result<()> {
    Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
}


fn fault_of<Value>(result: Result<Value, IsolationError>) -> Option<PortRangeFault> {
    match result {
        Err(IsolationError::PortRange(fault)) => Some(fault),
        _other => None,
    }
}


fn rows() -> Result<Vec<SettingRow>, IsolationError> {
    Ok(vec![(Some(START), Some(COUNT))])
}


fn free(workers: &RangeWorkers) -> bool {
    claim_worker(workers).is_some()
}


fn eventually_free(workers: &RangeWorkers) -> bool {
    (0..POLL_ATTEMPTS).any(|_attempt| {
        let available = free(workers);
        if !available {
            std::thread::sleep(POLL_PAUSE);
        }
        available
    })
}


#[test]
fn the_cap_bounds_the_claims_and_a_dropped_claim_frees_its_slot() -> TestResult {
    let workers = range_workers(CAP);
    let first = claim_worker(&workers);
    let second = claim_worker(&workers);
    assert!(first.is_some() && second.is_some());
    assert!(claim_worker(&workers).is_none());
    drop(first);
    let third = claim_worker(&workers);
    assert!(third.is_some());
    assert!(claim_worker(&workers).is_none());
    drop(second);
    drop(third);
    assert!(free(&workers));
    Ok(())
}


#[test]
fn a_pool_of_zero_never_claims_and_clones_share_their_slots() -> TestResult {
    assert!(claim_worker(&range_workers(0)).is_none());
    let workers = range_workers(1);
    let copy = workers.clone();
    let held = claim_worker(&copy);
    assert!(held.is_some());
    assert!(claim_worker(&workers).is_none());
    drop(held);
    assert!(free(&workers));
    Ok(())
}


#[test]
fn the_deadline_is_ten_seconds() -> TestResult {
    assert_eq!(PORT_RANGE_DEADLINE, Duration::from_secs(DEADLINE_SECONDS));
    Ok(())
}


#[test]
fn at_the_cap_no_thread_starts_and_the_answer_is_busy() -> TestResult {
    let workers = range_workers(0);
    let result = read_capped(HANG_GUARD, &workers, refusing_spawn, Box::new(rows));
    assert_eq!(fault_of(result), Some(PortRangeFault::Busy));
    Ok(())
}


#[test]
fn an_answer_gives_the_range_and_returns_the_slot_before_it_arrives() -> TestResult {
    let workers = range_workers(1);
    let ranges = read_capped(HANG_GUARD, &workers, spawn_thread, Box::new(rows))?;
    assert_eq!(ranges.v4, V4_RANGE);
    assert_eq!(ranges.v6, V4_RANGE);
    assert!(free(&workers));
    Ok(())
}


fn held_until(wait: Receiver<()>) -> Box<dyn FnOnce() -> Result<Vec<SettingRow>, IsolationError> + Send> {
    Box::new(move || wait.recv_timeout(HANG_GUARD).map_err(|_error| unreadable()).and_then(|()| rows()))
}


fn unreadable() -> IsolationError {
    IsolationError::PortRange(PortRangeFault::Unreadable)
}


#[test]
fn a_worker_held_past_the_deadline_keeps_its_slot_until_it_ends() -> TestResult {
    let workers = range_workers(1);
    let (release, wait) = channel::<()>();
    let late = read_capped(SHORT, &workers, spawn_thread, held_until(wait));
    assert_eq!(fault_of(late), Some(PortRangeFault::Timeout));
    assert!(!free(&workers));
    assert_eq!(
        fault_of(read_capped(HANG_GUARD, &workers, refusing_spawn, Box::new(rows))),
        Some(PortRangeFault::Busy)
    );
    release.send(())?;
    assert!(eventually_free(&workers));
    Ok(())
}


#[test]
fn two_late_workers_fill_a_cap_of_two_and_the_third_read_is_busy() -> TestResult {
    let workers = range_workers(CAP);
    let (release, wait) = channel::<()>();
    let (second_release, second_wait) = channel::<()>();
    let first = read_capped(SHORT, &workers, spawn_thread, held_until(wait));
    let second = read_capped(SHORT, &workers, spawn_thread, held_until(second_wait));
    let third = read_capped(SHORT, &workers, spawn_thread, Box::new(rows));
    assert_eq!(fault_of(first), Some(PortRangeFault::Timeout));
    assert_eq!(fault_of(second), Some(PortRangeFault::Timeout));
    assert_eq!(fault_of(third), Some(PortRangeFault::Busy));
    release.send(())?;
    second_release.send(())?;
    assert!(eventually_free(&workers));
    Ok(())
}


#[test]
fn a_thread_that_cannot_start_or_a_worker_that_dies_gives_its_slot_back() -> TestResult {
    let workers = range_workers(1);
    assert_eq!(
        fault_of(read_capped(HANG_GUARD, &workers, refusing_spawn, Box::new(rows))),
        Some(PortRangeFault::Unreadable)
    );
    assert!(free(&workers));
    let dying = read_capped(
        HANG_GUARD,
        &workers,
        spawn_thread,
        Box::new(|| -> Result<Vec<SettingRow>, IsolationError> { std::panic::resume_unwind(Box::new("worker died")) }),
    );
    assert_eq!(fault_of(dying), Some(PortRangeFault::Unreadable));
    assert!(eventually_free(&workers));
    Ok(())
}


#[test]
fn an_error_of_the_read_or_an_unusable_range_is_passed_on_and_frees_the_slot() -> TestResult {
    let workers = range_workers(1);
    let failed = read_capped(HANG_GUARD, &workers, spawn_thread, Box::new(|| Err(unreadable())));
    assert_eq!(fault_of(failed), Some(PortRangeFault::Unreadable));
    assert!(free(&workers));
    let invalid = read_capped(HANG_GUARD, &workers, spawn_thread, Box::new(|| Ok(vec![(Some(1), Some(1))])));
    assert_eq!(fault_of(invalid), Some(PortRangeFault::Invalid));
    assert!(free(&workers));
    Ok(())
}
