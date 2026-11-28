use crate::types::TestResult;
use std::sync::mpsc::channel;
use std::time::Duration;
use sys_windows::deadline::{run_bounded, spawn_thread};
use sys_windows::types::BoundedError;


const HANG_GUARD: Duration = Duration::from_secs(60);


const SHORT_MILLIS: u64 = 50;


const ANSWER: u32 = 42;


fn refusing_spawn(_job: Box<dyn FnOnce() + Send>) -> std::io::Result<()> {
    Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
}


#[test]
fn an_answer_before_the_deadline_comes_back() -> TestResult {
    assert_eq!(run_bounded(HANG_GUARD, spawn_thread, Box::new(|| ANSWER)), Ok(ANSWER));
    Ok(())
}


#[test]
fn a_worker_held_past_the_deadline_is_a_timeout_and_its_late_answer_is_dropped() -> TestResult {
    let (release, wait) = channel::<()>();
    let result = run_bounded(
        Duration::from_millis(SHORT_MILLIS),
        spawn_thread,
        Box::new(move || {
            let released = wait.recv_timeout(HANG_GUARD).is_ok();
            (released, ANSWER)
        }),
    );
    assert_eq!(result, Err(BoundedError::Timeout { millis: SHORT_MILLIS }));
    release.send(())?;
    Ok(())
}


#[test]
fn a_worker_that_dies_is_a_worker_failure() -> TestResult {
    let result = run_bounded(
        HANG_GUARD,
        spawn_thread,
        Box::new(|| -> u32 { std::panic::resume_unwind(Box::new("worker died")) }),
    );
    assert_eq!(result, Err(BoundedError::WorkerFailed));
    Ok(())
}


#[test]
fn a_thread_that_cannot_be_created_is_a_worker_failure() -> TestResult {
    assert_eq!(
        run_bounded(HANG_GUARD, refusing_spawn, Box::new(|| ANSWER)),
        Err(BoundedError::WorkerFailed)
    );
    Ok(())
}
