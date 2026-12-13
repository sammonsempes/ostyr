use crate::common::types::TestResult;
use core_config::main_helpers::{
    build_failure, build_multi_thread, checked_multi_thread_runtime, checked_multi_thread_runtime_with, note_sent, runtime_workers,
    runtime_workers_from, wait_failure, MAX_RUNTIME_WORKERS, RUNTIME_BUILD_DEADLINE,
};
use core_config::thread::spawn_job_named;
use core_config::types::BuildOutcome;
use std::io;
use std::num::NonZeroUsize;
use std::panic::resume_unwind;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::thread::JoinHandle;
use std::time::Duration;


const HANG_GUARD: Duration = Duration::from_secs(60);


const MARKER: &str = "MARKER-OS-TEXT";


const WORKERS: usize = 2;


const OVER_THE_CAP: usize = MAX_RUNTIME_WORKERS + 1;


fn refusing_spawn(_name: &'static str, _job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<JoinHandle<()>> {
    Err(io::Error::from(io::ErrorKind::WouldBlock))
}


fn failing_build(_workers: usize) -> BuildOutcome {
    Err(io::Error::new(io::ErrorKind::PermissionDenied, MARKER))
}


fn panicking_build(_workers: usize) -> BuildOutcome {
    resume_unwind(Box::new(MARKER))
}


fn timed_out(_receiver: &Receiver<BuildOutcome>, _deadline: Duration) -> Result<BuildOutcome, RecvTimeoutError> {
    Err(RecvTimeoutError::Timeout)
}


#[test]
fn a_built_runtime_is_returned() -> TestResult {
    let runtime = checked_multi_thread_runtime_with(WORKERS, spawn_job_named, build_multi_thread, Receiver::recv_timeout, HANG_GUARD)?;
    assert_eq!(runtime.block_on(async { WORKERS }), WORKERS);
    Ok(())
}


#[test]
fn the_production_entry_builds_and_refuses() -> TestResult {
    let runtime = checked_multi_thread_runtime(runtime_workers())?;
    assert_eq!(runtime.block_on(async { WORKERS }), WORKERS);
    let refused = checked_multi_thread_runtime(0).err().ok_or("zero workers built")?;
    assert_eq!(refused.kind(), io::ErrorKind::InvalidInput);
    assert!(RUNTIME_BUILD_DEADLINE > Duration::ZERO);
    Ok(())
}


#[test]
fn a_worker_count_outside_the_range_is_refused_before_any_thread_starts() -> TestResult {
    let refusals = [0, OVER_THE_CAP, usize::MAX]
        .map(|workers| checked_multi_thread_runtime_with(workers, refusing_spawn, build_multi_thread, Receiver::recv_timeout, HANG_GUARD).err());
    assert!(refusals
        .iter()
        .all(|refusal| refusal.as_ref().is_some_and(|error| error.kind() == io::ErrorKind::InvalidInput)));
    let at_the_cap = checked_multi_thread_runtime_with(
        MAX_RUNTIME_WORKERS,
        refusing_spawn,
        build_multi_thread,
        Receiver::recv_timeout,
        HANG_GUARD,
    );
    assert_eq!(at_the_cap.err().ok_or("built")?.kind(), io::ErrorKind::WouldBlock);
    let one = checked_multi_thread_runtime_with(1, refusing_spawn, build_multi_thread, Receiver::recv_timeout, HANG_GUARD);
    assert_eq!(one.err().ok_or("built")?.kind(), io::ErrorKind::WouldBlock);
    Ok(())
}


#[test]
fn a_refused_builder_spawn_keeps_its_kind_and_hides_the_os_text() -> TestResult {
    let refused = checked_multi_thread_runtime_with(WORKERS, refusing_spawn, build_multi_thread, Receiver::recv_timeout, HANG_GUARD)
        .err()
        .ok_or("built")?;
    assert_eq!(refused.kind(), io::ErrorKind::WouldBlock);
    assert_eq!(refused.to_string(), "the system refused the runtime-build thread");
    assert!(refused.raw_os_error().is_none());
    Ok(())
}


#[test]
fn a_failed_build_keeps_its_kind_with_fixed_text() -> TestResult {
    let failed = checked_multi_thread_runtime_with(WORKERS, spawn_job_named, failing_build, Receiver::recv_timeout, HANG_GUARD)
        .err()
        .ok_or("built")?;
    assert_eq!(failed.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(failed.to_string(), "the runtime could not be built");
    assert!(!format!("{failed:?}").contains(MARKER));
    assert_eq!(
        build_failure(io::Error::from(io::ErrorKind::WouldBlock)).kind(),
        io::ErrorKind::WouldBlock
    );
    Ok(())
}


#[test]
fn a_panicking_build_is_a_named_failure() -> TestResult {
    let failed = checked_multi_thread_runtime_with(WORKERS, spawn_job_named, panicking_build, Receiver::recv_timeout, HANG_GUARD)
        .err()
        .ok_or("built")?;
    assert_eq!(failed.to_string(), "runtime build failed");
    assert!(!format!("{failed:?}").contains(MARKER));
    Ok(())
}


#[test]
fn a_build_that_does_not_finish_is_a_named_timeout() -> TestResult {
    let failed = checked_multi_thread_runtime_with(WORKERS, spawn_job_named, failing_build, timed_out, HANG_GUARD)
        .err()
        .ok_or("built")?;
    assert_eq!(failed.kind(), io::ErrorKind::TimedOut);
    assert_eq!(failed.to_string(), "runtime build did not finish");
    assert_eq!(wait_failure(RecvTimeoutError::Timeout).kind(), io::ErrorKind::TimedOut);
    Ok(())
}


#[test]
fn a_late_runtime_is_logged_and_the_default_worker_count_is_in_range() -> TestResult {
    note_sent(false);
    note_sent(true);
    assert!((1..=MAX_RUNTIME_WORKERS).contains(&runtime_workers()));
    Ok(())
}


fn unreadable() -> io::Result<NonZeroUsize> {
    Err(io::Error::other(MARKER))
}


fn huge() -> io::Result<NonZeroUsize> {
    Ok(NonZeroUsize::MAX)
}


fn single() -> io::Result<NonZeroUsize> {
    Ok(NonZeroUsize::MIN)
}


#[test]
fn the_worker_count_is_clamped_and_an_unreadable_count_gives_one() -> TestResult {
    assert_eq!(runtime_workers_from(unreadable), 1);
    assert_eq!(runtime_workers_from(huge), MAX_RUNTIME_WORKERS);
    assert_eq!(runtime_workers_from(single), 1);
    Ok(())
}
