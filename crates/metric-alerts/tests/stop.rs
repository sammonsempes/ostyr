mod common;


use common::types::TestResult;
use core_config::heartbeat::{HeartbeatState, VerdictState};
use metric_alerts::model::RuleFile;
use metric_alerts::service::{serve, Heartbeat, Live, PassReport, ServeEnd, ServiceSettings};
use metric_alerts::signals::Reloaders;
use metric_alerts::types::{InterruptWait, PassFuture};
use std::cell::Cell;
use std::future::{pending, ready, Future};
use std::io;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;


const ROUND_SECONDS: u64 = 60;


const NOW: u64 = 1_700_000_000;


const YIELDS: usize = 20;


const ONE_ROUND: u64 = 1;


const NO_WAITS: u64 = 0;


const MAX_TENANTS: usize = 1;


fn live() -> Live {
    let settings = ServiceSettings {
        fetch_settings: PathBuf::from("/f.yaml"),
        rules_file: PathBuf::from("/r.yaml"),
        pg_settings: PathBuf::from("/p.yaml"),
        tenants: vec!["a".to_owned()],
        round_seconds: ROUND_SECONDS,
        max_tenants: MAX_TENANTS,
        audit_file: PathBuf::from("/a.log"),
        heartbeat_file: None,
    };
    Live {
        settings: Arc::new(settings),
        rules: Arc::new(RuleFile { rules: Vec::new() }),
        stop: Arc::new(AtomicBool::new(false)),
    }
}


fn no_heartbeat() -> Heartbeat {
    Heartbeat {
        path: None,
        state: HeartbeatState::default(),
        verdict: VerdictState::default(),
    }
}


fn wait_forever(_duration: Duration) -> Pin<Box<dyn Future<Output = ()>>> {
    Box::pin(pending())
}


fn external_interrupt() -> (oneshot::Sender<()>, InterruptWait) {
    let (sender, receiver) = oneshot::channel::<()>();
    (sender, Box::pin(async move { receiver.await.map_err(io::Error::other) }))
}


#[tokio::test]
async fn an_interrupt_during_a_pass_lets_the_pass_finish_and_ends_the_service_after_it() -> TestResult {
    let (entered_sender, entered) = oneshot::channel::<()>();
    let (release_sender, release) = oneshot::channel::<()>();
    let (interrupt_sender, mut interrupt) = external_interrupt();
    let completed = Arc::new(AtomicBool::new(false));
    let completed_in_pass = Arc::clone(&completed);
    let mut entered_slot = Some(entered_sender);
    let mut release_slot = Some(release);
    let mut pass = move |_live: Live, _at: u64| -> PassFuture {
        let entered_now = entered_slot.take();
        let release_now = release_slot.take();
        let done = Arc::clone(&completed_in_pass);
        Box::pin(async move {
            if let Some(sender) = entered_now {
                assert!(sender.send(()).is_ok());
            }
            if let Some(receiver) = release_now {
                assert!(receiver.await.is_ok());
            }
            done.store(true, Ordering::SeqCst);
            PassReport::default()
        })
    };
    let now = || NOW;
    let mut no_beat = no_heartbeat();
    let serving = serve(ONE_ROUND + 1, &live, &now, &mut pass, &wait_forever, &mut interrupt, &mut no_beat);
    let driver = async {
        entered.await?;
        interrupt_sender.send(()).map_err(|()| "interrupt receiver gone")?;
        for _ in 0..YIELDS {
            tokio::task::yield_now().await;
        }
        assert!(!completed.load(Ordering::SeqCst), "the service ended before the pass in flight");
        release_sender.send(()).map_err(|()| "release receiver gone")?;
        Ok::<(), Box<dyn std::error::Error>>(())
    };
    let (end, driven) = tokio::join!(serving, driver);
    driven?;
    assert!(completed.load(Ordering::SeqCst));
    assert_eq!(
        end?,
        ServeEnd {
            rounds: ONE_ROUND,
            clock_skips: 0,
            interrupted: true
        }
    );
    Ok(())
}


#[tokio::test]
async fn an_interrupt_before_the_first_round_runs_no_pass() -> TestResult {
    let mut interrupt: InterruptWait = Box::pin(ready(Ok(())));
    let passes = Arc::new(AtomicU64::new(0));
    let passes_in_pass = Arc::clone(&passes);
    let mut pass = move |_live: Live, _at: u64| -> PassFuture {
        passes_in_pass.fetch_add(1, Ordering::SeqCst);
        Box::pin(ready(PassReport::default()))
    };
    let now = || NOW;
    let end = serve(u64::MAX, &live, &now, &mut pass, &wait_forever, &mut interrupt, &mut no_heartbeat()).await?;
    assert_eq!(passes.load(Ordering::SeqCst), 0);
    assert_eq!(
        end,
        ServeEnd {
            rounds: 0,
            clock_skips: 0,
            interrupted: true
        }
    );
    Ok(())
}


#[tokio::test]
async fn an_interrupt_during_the_pause_ends_the_service_after_that_round() -> TestResult {
    let (sender, mut interrupt) = external_interrupt();
    let mut sender_slot = Some(sender);
    let mut pass = move |_live: Live, _at: u64| -> PassFuture {
        if let Some(held) = sender_slot.take() {
            assert!(held.send(()).is_ok());
        }
        Box::pin(ready(PassReport::default()))
    };
    let now = || NOW;
    let waits = Cell::new(NO_WAITS);
    let wait = |duration: Duration| {
        waits.set(waits.get() + 1);
        wait_forever(duration)
    };
    let end = serve(u64::MAX, &live, &now, &mut pass, &wait, &mut interrupt, &mut no_heartbeat()).await?;
    assert_eq!(end.rounds, ONE_ROUND);
    assert!(end.interrupted);
    assert_eq!(waits.get(), 1);
    Ok(())
}


#[tokio::test]
async fn an_interrupt_source_that_fails_during_the_pause_is_an_error() -> TestResult {
    let (sender, mut interrupt) = external_interrupt();
    let mut sender_slot = Some(sender);
    let mut pass = move |_live: Live, _at: u64| -> PassFuture {
        drop(sender_slot.take());
        Box::pin(ready(PassReport::default()))
    };
    let now = || NOW;
    let error = serve(u64::MAX, &live, &now, &mut pass, &wait_forever, &mut interrupt, &mut no_heartbeat())
        .await
        .err()
        .ok_or("expected the failed interrupt source")?;
    assert!(error.to_string().contains("channel closed"), "{error}");
    Ok(())
}


#[test]
fn dropping_the_reload_sources_stops_what_is_left() -> TestResult {
    let stopped = Arc::new(AtomicU64::new(0));
    let counted = Arc::clone(&stopped);
    let reloaders = Reloaders {
        stoppers: vec![Box::new(move || {
            counted.fetch_add(1, Ordering::SeqCst);
        })],
    };
    drop(reloaders);
    assert_eq!(stopped.load(Ordering::SeqCst), 1);
    Ok(())
}
