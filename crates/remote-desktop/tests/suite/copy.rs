use crate::common::gate::{client, DUPLEX_BYTES, HANG_GUARD_SECONDS, SHORT_MILLIS};
use crate::common::types::TestResult;
use remote_desktop::copy::{idle_expired, new_activity, pump, run_copy, touch};
use remote_desktop::gate_model::{Deadline, End, Halves, Limits};
use remote_desktop::types::BoxRead;
use socket2::SockRef;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{duplex, split, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::{advance, timeout, Instant};


const TINY_BUFFER: usize = 1;


const IDLE: Duration = Duration::from_secs(40);


const STEP: Duration = Duration::from_secs(30);


const TOUCHED: usize = 5;


fn short() -> Duration {
    Duration::from_millis(SHORT_MILLIS)
}


fn limits(idle: Duration, lifetime: Duration) -> Limits {
    Limits {
        idle,
        lifetime,
        write: short(),
        ..Limits::default()
    }
}


fn quiet() -> watch::Receiver<bool> {
    let (sender, receiver) = watch::channel(false);
    std::mem::forget(sender);
    receiver
}


fn halves_of(stream: tokio::io::DuplexStream) -> Halves {
    let (read, write) = split(stream);
    Halves {
        read: Box::new(read),
        write: Box::new(write),
    }
}


async fn reset_reader() -> Result<BoxRead, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let connecting = TcpStream::connect(listener.local_addr()?);
    let (accepted, outcome) = tokio::join!(listener.accept(), connecting);
    let (server, _peer) = accepted?;
    let client_side = outcome?;
    SockRef::from(&client_side).set_linger(Some(Duration::ZERO))?;
    drop(client_side);
    let (read, _write) = server.into_split();
    Ok(Box::new(read))
}


#[tokio::test]
async fn a_source_that_ends_shuts_the_writer_down_and_counts_the_bytes() -> TestResult {
    let (source_near, mut source_far) = duplex(DUPLEX_BYTES);
    let (sink_near, mut sink_far) = duplex(DUPLEX_BYTES);
    let activity = Arc::new(new_activity());
    let (source_read, _source_write) = split(source_near);
    let (_sink_read, sink_write) = split(sink_near);
    let running = tokio::spawn(pump(Box::new(source_read), Box::new(sink_write), Arc::clone(&activity), short()));
    source_far.write_all(b"hello").await?;
    drop(source_far);
    let end = timeout(Duration::from_secs(HANG_GUARD_SECONDS), running).await??;
    assert_eq!(end, End::PeerClosed);
    let mut received = Vec::new();
    sink_far.read_to_end(&mut received).await?;
    assert_eq!(received, b"hello");
    assert_eq!(activity.bytes.load(Ordering::Relaxed), TOUCHED as u64);
    Ok(())
}


#[tokio::test]
async fn a_write_that_never_completes_ends_with_a_write_timeout() -> TestResult {
    let (source_near, mut source_far) = duplex(DUPLEX_BYTES);
    let (sink_near, sink_far) = duplex(TINY_BUFFER);
    let (source_read, _source_write) = split(source_near);
    let (_sink_read, sink_write) = split(sink_near);
    let running = tokio::spawn(pump(Box::new(source_read), Box::new(sink_write), Arc::new(new_activity()), short()));
    source_far.write_all(b"much more than one byte").await?;
    let end = timeout(Duration::from_secs(HANG_GUARD_SECONDS), running).await??;
    assert_eq!(end, End::WriteTimeout);
    drop(sink_far);
    Ok(())
}


#[tokio::test]
async fn a_closed_destination_is_a_write_failure() -> TestResult {
    let (source_near, mut source_far) = duplex(DUPLEX_BYTES);
    let (sink_near, sink_far) = duplex(DUPLEX_BYTES);
    drop(sink_far);
    let (source_read, _source_write) = split(source_near);
    let (_sink_read, sink_write) = split(sink_near);
    let running = tokio::spawn(pump(Box::new(source_read), Box::new(sink_write), Arc::new(new_activity()), short()));
    source_far.write_all(b"data").await?;
    let end = timeout(Duration::from_secs(HANG_GUARD_SECONDS), running).await??;
    assert_eq!(end, End::WriteFailed);
    Ok(())
}


#[tokio::test]
async fn a_reset_source_is_a_read_failure() -> TestResult {
    let reader = reset_reader().await?;
    let (sink_near, _sink_far) = duplex(DUPLEX_BYTES);
    let (_sink_read, sink_write) = split(sink_near);
    let end = timeout(
        Duration::from_secs(HANG_GUARD_SECONDS),
        pump(reader, Box::new(sink_write), Arc::new(new_activity()), short()),
    )
    .await?;
    assert_eq!(end, End::ReadFailed);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_idle_deadline_counts_bytes_arriving_from_either_side() -> TestResult {
    let activity = Arc::new(new_activity());
    let watcher = tokio::spawn(idle_expired(Arc::clone(&activity), IDLE));
    advance(STEP).await;
    touch(&activity, TOUCHED);
    advance(STEP).await;
    tokio::task::yield_now().await;
    assert!(!watcher.is_finished());
    advance(STEP).await;
    advance(STEP).await;
    assert_eq!(timeout(Duration::from_secs(HANG_GUARD_SECONDS), watcher).await??, Some(true));
    Ok(())
}


#[tokio::test]
async fn a_session_ends_when_the_first_leg_closes() -> TestResult {
    let (viewer, viewer_far) = client();
    let (device, _device_far) = client();
    let (upstream_viewer, _uv_far) = client();
    let (upstream_device, _ud_far) = client();
    drop(viewer_far);
    let ended = timeout(
        Duration::from_secs(HANG_GUARD_SECONDS),
        run_copy(
            viewer,
            device,
            upstream_viewer,
            upstream_device,
            &limits(Duration::from_secs(HANG_GUARD_SECONDS), Duration::from_secs(HANG_GUARD_SECONDS)),
            Deadline {
                at: Instant::now() + Duration::from_secs(HANG_GUARD_SECONDS),
                end: End::Lifetime,
            },
            quiet(),
        ),
    )
    .await?;
    assert_eq!(ended.end, End::PeerClosed);
    Ok(())
}


#[tokio::test]
async fn a_silent_session_ends_idle_and_a_long_idle_ends_at_the_lifetime() -> TestResult {
    let (viewer, _viewer_far) = client();
    let (device, _device_far) = client();
    let (upstream_viewer, _uv_far) = client();
    let (upstream_device, _ud_far) = client();
    let idle = timeout(
        Duration::from_secs(HANG_GUARD_SECONDS),
        run_copy(
            viewer,
            device,
            upstream_viewer,
            upstream_device,
            &limits(short(), Duration::from_secs(HANG_GUARD_SECONDS)),
            Deadline {
                at: Instant::now() + Duration::from_secs(HANG_GUARD_SECONDS),
                end: End::Lifetime,
            },
            quiet(),
        ),
    )
    .await?;
    assert_eq!(idle.end, End::Idle);
    let (viewer_two, _a) = client();
    let (device_two, _b) = client();
    let (up_viewer_two, _c) = client();
    let (up_device_two, _d) = client();
    let lifetime = timeout(
        Duration::from_secs(HANG_GUARD_SECONDS),
        run_copy(
            viewer_two,
            device_two,
            up_viewer_two,
            up_device_two,
            &limits(Duration::from_secs(HANG_GUARD_SECONDS), short()),
            Deadline {
                at: Instant::now() + short(),
                end: End::Lifetime,
            },
            quiet(),
        ),
    )
    .await?;
    assert_eq!(lifetime.end, End::Lifetime);
    Ok(())
}


#[tokio::test]
async fn a_peer_that_stops_reading_ends_the_session_with_a_write_timeout() -> TestResult {
    let (viewer, mut viewer_far) = client();
    let (device, _device_far) = client();
    let (stuck_near, _stuck_far) = duplex(TINY_BUFFER);
    let upstream_viewer = halves_of(stuck_near);
    let (upstream_device, _ud_far) = client();
    viewer_far.write_all(b"more bytes than the upstream buffer holds").await?;
    let ended = timeout(
        Duration::from_secs(HANG_GUARD_SECONDS),
        run_copy(
            viewer,
            device,
            upstream_viewer,
            upstream_device,
            &limits(Duration::from_secs(HANG_GUARD_SECONDS), Duration::from_secs(HANG_GUARD_SECONDS)),
            Deadline {
                at: Instant::now() + Duration::from_secs(HANG_GUARD_SECONDS),
                end: End::Lifetime,
            },
            quiet(),
        ),
    )
    .await?;
    assert_eq!(ended.end, End::WriteTimeout);
    Ok(())
}


#[tokio::test]
async fn a_cancelled_session_ends_with_the_cancelled_reason() -> TestResult {
    let (viewer, _viewer_far) = client();
    let (device, _device_far) = client();
    let (upstream_viewer, _uv_far) = client();
    let (upstream_device, _ud_far) = client();
    let (sender, cancel) = watch::channel(false);
    let running = tokio::spawn(async move {
        run_copy(
            viewer,
            device,
            upstream_viewer,
            upstream_device,
            &limits(Duration::from_secs(HANG_GUARD_SECONDS), Duration::from_secs(HANG_GUARD_SECONDS)),
            Deadline {
                at: Instant::now() + Duration::from_secs(HANG_GUARD_SECONDS),
                end: End::Lifetime,
            },
            cancel,
        )
        .await
    });
    sender.send(true)?;
    let ended = timeout(Duration::from_secs(HANG_GUARD_SECONDS), running).await??;
    assert_eq!(ended.end, End::Cancelled);
    Ok(())
}


#[tokio::test]
async fn a_deadline_names_its_end_word() -> TestResult {
    let (viewer, _viewer_far) = client();
    let (device, _device_far) = client();
    let (upstream_viewer, _uv_far) = client();
    let (upstream_device, _ud_far) = client();
    let hang = Duration::from_secs(HANG_GUARD_SECONDS);
    let ended = timeout(
        hang,
        run_copy(
            viewer,
            device,
            upstream_viewer,
            upstream_device,
            &limits(hang, hang),
            Deadline {
                at: Instant::now() + short(),
                end: End::SessionEnd,
            },
            quiet(),
        ),
    )
    .await?;
    assert_eq!(ended.end, End::SessionEnd);
    Ok(())
}
