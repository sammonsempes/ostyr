#![cfg(unix)]


#[path = "common/types.rs"]
mod types;


use cloud_posture::serve::{relay_signals, send_stop, stop_channel};
use signal_hook::consts::{SIGINT, SIGTERM};
use std::sync::LazyLock;
use std::time::Duration;
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::mpsc::channel;
use tokio::time::timeout;
use types::TestResult;


const HANG_GUARD: Duration = Duration::from_secs(120);


const TWO: usize = 2;


static ANCHOR: LazyLock<bool> =
    LazyLock::new(|| tracing::subscriber::set_global_default(tracing_subscriber::fmt().with_writer(std::io::sink).finish()).is_ok());


#[tokio::test(flavor = "multi_thread")]
async fn sigterm_and_sigint_each_queue_one_stop_request() -> TestResult {
    assert!(*ANCHOR);
    let mut stops = stop_channel()?;
    assert!(signal_hook::low_level::raise(SIGTERM).is_ok());
    assert!(timeout(HANG_GUARD, stops.recv()).await?.is_some());
    assert!(signal_hook::low_level::raise(SIGINT).is_ok());
    assert!(timeout(HANG_GUARD, stops.recv()).await?.is_some());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_closed_queue_is_named_and_does_not_stop_the_sender() -> TestResult {
    assert!(*ANCHOR);
    let (sender, receiver) = channel(1);
    drop(receiver);
    send_stop(&sender).await;
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_relay_ends_after_its_bounded_number_of_requests() -> TestResult {
    assert!(*ANCHOR);
    let terminate = signal(SignalKind::terminate())?;
    let interrupt = signal(SignalKind::interrupt())?;
    let (sender, mut stops) = channel(TWO);
    let relay = tokio::spawn(relay_signals(terminate, interrupt, sender, TWO));
    assert!(signal_hook::low_level::raise(SIGTERM).is_ok());
    assert!(timeout(HANG_GUARD, stops.recv()).await?.is_some());
    assert!(signal_hook::low_level::raise(SIGINT).is_ok());
    assert!(timeout(HANG_GUARD, stops.recv()).await?.is_some());
    timeout(HANG_GUARD, relay).await??;
    assert!(stops.recv().await.is_none());
    Ok(())
}
