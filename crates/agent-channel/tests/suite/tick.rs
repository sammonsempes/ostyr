use crate::app::fixture;
use crate::harness::{bounded, empty_revocation, init_logging, long_tempdir, make_platform, server_paths};
use crate::services::settings;
use crate::state::{discarding_audit, envelope_source, make_audited_state, new_stored, recording_sink};
use crate::types::TestResult;
use agent_channel::model::{RelayListener, ServerTick};
use agent_channel::server::{run_tick, serve_with_relay, tick_parts, tick_stream};
use agent_channel::server_app::{bind_server, file_sources, run_server_ticking};
use agent_channel::services::channel_router;
use agent_channel::tls::server_config;
use futures_util::{stream, FutureExt, StreamExt};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio_stream::wrappers::TcpListenerStream;


const PERIOD: Duration = Duration::from_millis(5);


const TICKS_WANTED: usize = 3;


const FLOOD: usize = 40;


const LONG_PERIOD_SECONDS: u64 = 60;


const CALLS_MADE: usize = 2;


const STALL_PERIODS: u64 = 3;


#[tokio::test(start_paused = true)]
async fn the_tick_stream_yields_once_per_period() -> TestResult {
    let mut ticks = tick_stream(Duration::from_secs(LONG_PERIOD_SECONDS));
    let first = ticks.next().await;
    let second = ticks.next().await;
    assert_eq!((first, second), (Some(()), Some(())));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_stall_longer_than_three_periods_gives_one_tick_then_waits_a_period() -> TestResult {
    let mut ticks = tick_stream(Duration::from_secs(LONG_PERIOD_SECONDS));
    assert_eq!(ticks.next().await, Some(()));
    tokio::time::advance(Duration::from_secs(LONG_PERIOD_SECONDS * STALL_PERIODS)).await;
    assert_eq!(ticks.next().now_or_never(), Some(Some(())));
    assert!(ticks.next().now_or_never().is_none());
    tokio::time::advance(Duration::from_secs(LONG_PERIOD_SECONDS)).await;
    assert_eq!(ticks.next().now_or_never(), Some(Some(())));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_zero_period_is_raised_to_the_minimum() -> TestResult {
    let mut ticks = tick_stream(Duration::ZERO);
    assert_eq!(ticks.next().await, Some(()));
    Ok(())
}


#[tokio::test]
async fn without_a_tick_the_stream_is_empty_and_the_callback_absent() -> TestResult {
    let (mut ticks, callback) = tick_parts(None);
    assert!(ticks.next().await.is_none());
    assert!(callback.is_none());
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn with_a_tick_the_parts_are_the_stream_and_the_callback() -> TestResult {
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&calls);
    let (mut ticks, mut callback) = tick_parts(Some(ServerTick {
        period: PERIOD,
        on_tick: Box::new(move || {
            counted.fetch_add(1, Ordering::SeqCst);
        }),
    }));
    assert_eq!(ticks.next().await, Some(()));
    run_tick(&mut callback);
    run_tick(&mut callback);
    assert_eq!(calls.load(Ordering::SeqCst), CALLS_MADE);
    run_tick(&mut None);
    Ok(())
}


#[tokio::test]
async fn the_accept_loop_ticks_while_a_flood_of_silent_connections_arrives() -> TestResult {
    init_logging()?;
    let dir = long_tempdir()?;
    let platform = make_platform()?;
    let paths = server_paths(dir.path(), &platform)?;
    let state = make_audited_state(
        settings(|_| {}),
        recording_sink(new_stored()),
        envelope_source(Vec::new()),
        discarding_audit(),
    );
    let revocation = empty_revocation(&paths)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let (sender, mut received) = mpsc::unbounded_channel::<()>();
    let (stop, stopped) = oneshot::channel::<()>();
    let handle = tokio::spawn(serve_with_relay(
        Box::pin(TcpListenerStream::new(listener)),
        RelayListener {
            incoming: Box::pin(tokio_stream::pending()),
            header_limit: PERIOD,
        },
        server_config(&paths)?,
        channel_router(Arc::clone(&state)),
        Arc::clone(&state),
        revocation.watcher,
        (
            Box::pin(async move {
                if let Err(error) = stopped.await {
                    tracing::warn!(%error, "shutdown sender dropped");
                }
            }),
            Some(ServerTick {
                period: PERIOD,
                on_tick: Box::new(move || {
                    if let Err(error) = sender.send(()) {
                        tracing::warn!(%error, "tick receiver dropped");
                    }
                }),
            }),
        ),
    ));
    let mut held = Vec::new();
    for _ in 0..FLOOD {
        held.push(TcpStream::connect(address).await?);
    }
    for _ in 0..TICKS_WANTED {
        bounded(received.recv()).await?.ok_or("the tick channel closed")?;
    }
    stop.send(()).map_err(|()| "server already stopped")?;
    bounded(handle).await??;
    drop(held);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn ticks_keep_coming_while_connections_are_still_arriving() -> TestResult {
    init_logging()?;
    let dir = long_tempdir()?;
    let platform = make_platform()?;
    let paths = server_paths(dir.path(), &platform)?;
    let state = make_audited_state(
        settings(|_| {}),
        recording_sink(new_stored()),
        envelope_source(Vec::new()),
        discarding_audit(),
    );
    let revocation = empty_revocation(&paths)?;
    let arrivals = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&arrivals);
    let flood = stream::unfold(0, move |sent| {
        let counter = Arc::clone(&counted);
        async move {
            if sent < FLOOD {
                tokio::time::advance(PERIOD).await;
                counter.fetch_add(1, Ordering::SeqCst);
                Some((Err(std::io::Error::other("one more arrival")), sent + 1))
            } else {
                None
            }
        }
    })
    .chain(stream::pending());
    let (sender, mut received) = mpsc::unbounded_channel::<usize>();
    let (stop, stopped) = oneshot::channel::<()>();
    let handle = tokio::spawn(serve_with_relay(
        Box::pin(flood),
        RelayListener {
            incoming: Box::pin(tokio_stream::pending()),
            header_limit: PERIOD,
        },
        server_config(&paths)?,
        channel_router(Arc::clone(&state)),
        Arc::clone(&state),
        revocation.watcher,
        (
            Box::pin(async move {
                if let Err(error) = stopped.await {
                    tracing::warn!(%error, "shutdown sender dropped");
                }
            }),
            Some(ServerTick {
                period: PERIOD,
                on_tick: Box::new(move || {
                    if let Err(error) = sender.send(arrivals.load(Ordering::SeqCst)) {
                        tracing::warn!(%error, "tick receiver dropped");
                    }
                }),
            }),
        ),
    ));
    let mut ticked_at = Vec::new();
    for _ in 0..=TICKS_WANTED {
        ticked_at.push(bounded(received.recv()).await?.ok_or("the tick channel closed")?);
    }
    let during = ticked_at.iter().filter(|&&at| at > 0 && at < FLOOD).count();
    assert!(during >= TICKS_WANTED, "{ticked_at:?}");
    stop.send(()).map_err(|()| "server already stopped")?;
    bounded(handle).await??;
    Ok(())
}


#[tokio::test]
async fn run_server_ticking_runs_the_callback_from_its_accept_loop() -> TestResult {
    init_logging()?;
    let dir = long_tempdir()?;
    let server = fixture(dir.path())?.server;
    let listener = bind_server(&server).await?;
    let (sender, mut received) = mpsc::unbounded_channel::<()>();
    let (stop, stopped) = oneshot::channel::<()>();
    let (ready, started) = oneshot::channel::<()>();
    let handle = tokio::spawn(run_server_ticking(
        server.clone(),
        (listener, None),
        Box::pin(async move {
            if let Err(error) = stopped.await {
                tracing::warn!(%error, "shutdown sender dropped");
            }
        }),
        file_sources(&server)?,
        (
            Some(ready),
            ServerTick {
                period: PERIOD,
                on_tick: Box::new(move || {
                    if let Err(error) = sender.send(()) {
                        tracing::warn!(%error, "tick receiver dropped");
                    }
                }),
            },
        ),
    ));
    bounded(started).await??;
    for _ in 0..TICKS_WANTED {
        bounded(received.recv()).await?.ok_or("the tick channel closed")?;
    }
    stop.send(()).map_err(|()| "server already stopped")?;
    bounded(handle).await???;
    Ok(())
}
