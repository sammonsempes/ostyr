use crate::common::types::TestResult;
use core_config::thread::{hand_over, lost, note_delivery, run_handed_stop, spawn_job_named, stop_off_runtime, thread_refused};
use core_config::types::{Handover, StopBody};
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use tokio::sync::oneshot;


const STOP_THREAD: &str = "core-config-stop-test";


const MARKER: &str = "MARKER-OS-TEXT";


const EAGAIN: i32 = 11;


const POLL_CAP: u32 = 3000;


const POLL_STEP: Duration = Duration::from_millis(10);


static INNER: OnceLock<JoinHandle<()>> = OnceLock::new();


fn refuse(_name: &'static str, _job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<JoinHandle<()>> {
    Err(io::Error::from_raw_os_error(EAGAIN))
}


fn drop_job(name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<JoinHandle<()>> {
    drop(job);
    spawn_job_named(name, Box::new(|| {}))
}


fn keep_inner(name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<JoinHandle<()>> {
    let inner = spawn_job_named(name, job)?;
    INNER.set(inner).map_err(|_taken| io::Error::other("inner handle already set"))?;
    spawn_job_named(name, Box::new(|| {}))
}


fn counting(counter: &Arc<AtomicUsize>, verdict: bool) -> StopBody {
    let owned = Arc::clone(counter);
    Box::new(move || {
        owned.fetch_add(1, Ordering::SeqCst);
        verdict
    })
}


#[test]
fn spawn_job_named_names_the_thread() -> TestResult {
    let (sender, receiver) = channel();
    let handle = spawn_job_named(
        STOP_THREAD,
        Box::new(move || {
            if sender.send(thread::current().name().map(str::to_owned)).is_err() {
                tracing::debug!("receiver gone");
            }
        }),
    )?;
    handle.join().map_err(|_panic| "job panicked")?;
    assert_eq!(receiver.recv()?.as_deref(), Some(STOP_THREAD));
    Ok(())
}


#[tokio::test]
async fn a_refused_spawn_runs_the_stop_inline_once_and_returns_its_result() -> TestResult {
    let counter = Arc::new(AtomicUsize::new(0));
    let (sender, receiver) = channel();
    let stop: StopBody = Box::new(move || {
        if sender.send(thread::current().id()).is_err() {
            tracing::debug!("receiver gone");
        }
        false
    });
    assert!(!stop_off_runtime(refuse, STOP_THREAD, stop).await);
    assert_eq!(receiver.recv()?, thread::current().id());
    assert!(stop_off_runtime(refuse, STOP_THREAD, counting(&counter, true)).await);
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    Ok(())
}


#[tokio::test]
async fn an_accepted_spawn_runs_the_stop_once_on_the_named_thread() -> TestResult {
    let counter = Arc::new(AtomicUsize::new(0));
    let (sender, receiver) = channel();
    let stop: StopBody = Box::new(move || {
        if sender.send(thread::current().name().map(str::to_owned)).is_err() {
            tracing::debug!("receiver gone");
        }
        false
    });
    assert!(!stop_off_runtime(spawn_job_named, STOP_THREAD, stop).await);
    assert_eq!(receiver.recv()?.as_deref(), Some(STOP_THREAD));
    assert!(stop_off_runtime(spawn_job_named, STOP_THREAD, counting(&counter, true)).await);
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    Ok(())
}


#[tokio::test]
async fn a_panicking_stop_is_false_on_both_paths() -> TestResult {
    let panics = || -> StopBody { Box::new(|| std::panic::resume_unwind(Box::new("stop panicked"))) };
    assert!(!stop_off_runtime(refuse, STOP_THREAD, panics()).await);
    assert!(!stop_off_runtime(spawn_job_named, STOP_THREAD, panics()).await);
    Ok(())
}


#[tokio::test]
async fn a_dropped_job_runs_the_stop_inline_once() -> TestResult {
    let counter = Arc::new(AtomicUsize::new(0));
    assert!(stop_off_runtime(drop_job, STOP_THREAD, counting(&counter, true)).await);
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    Ok(())
}


#[test]
fn hand_over_gives_the_stop_back_when_nobody_listens() -> TestResult {
    let counter = Arc::new(AtomicUsize::new(0));
    let (stops, stop_receiver) = channel::<StopBody>();
    drop(stop_receiver);
    let (_result_sender, result) = oneshot::channel::<bool>();
    let handover = hand_over(STOP_THREAD, stops, counting(&counter, true), result);
    assert!(matches!(handover, Handover::Inline(true)));
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    Ok(())
}


#[test]
fn a_refusal_error_holds_no_os_text() -> TestResult {
    let refused = thread_refused(STOP_THREAD, io::Error::other(MARKER));
    let shown = format!("{refused}");
    let debug = format!("{refused:?}");
    assert_eq!(shown, format!("the system refused the {STOP_THREAD} thread"));
    assert!(!shown.contains(MARKER) && !debug.contains(MARKER));
    assert!(std::error::Error::source(&refused).is_none());
    assert_eq!(refused.kind, io::ErrorKind::Other);
    Ok(())
}


#[tokio::test]
async fn a_lost_result_is_false() -> TestResult {
    let (sender, receiver) = oneshot::channel::<bool>();
    drop(sender);
    let closed = receiver.await.err().ok_or("the receiver should be closed")?;
    assert!(!lost(closed));
    Ok(())
}


#[test]
fn a_thread_without_a_stop_answers_false_and_a_dropped_caller_is_noted() -> TestResult {
    let (stops, stop_receiver) = channel::<StopBody>();
    drop(stops);
    let (result_sender, mut result) = oneshot::channel::<bool>();
    run_handed_stop(STOP_THREAD, stop_receiver, result_sender);
    assert_eq!(result.try_recv(), Ok(false));
    let (late_sender, late_receiver) = oneshot::channel::<bool>();
    drop(late_receiver);
    let (late_stops, late_stop_receiver) = channel::<StopBody>();
    drop(late_stops);
    run_handed_stop(STOP_THREAD, late_stop_receiver, late_sender);
    note_delivery(true);
    Ok(())
}


#[test]
fn a_cancelled_stop_still_finishes_on_its_thread() -> TestResult {
    let (release, released) = channel::<()>();
    let (ran, ran_receiver) = channel::<()>();
    let stop: StopBody = Box::new(move || {
        let waited = released.recv().is_ok();
        let reported = ran.send(()).is_ok();
        waited && reported
    });
    let future = stop_off_runtime(keep_inner, STOP_THREAD, stop);
    drop(future);
    release.send(())?;
    ran_receiver.recv()?;
    let inner = INNER.get().ok_or("the stop thread was not recorded")?;
    let finished = (0..POLL_CAP).any(|_poll| {
        thread::sleep(POLL_STEP);
        inner.is_finished()
    });
    assert!(finished);
    Ok(())
}
