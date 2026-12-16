use crate::gate_model::{Deadline, End, Ended, Halves, Limits, BUFFER_BYTES};
use crate::types::{BoxRead, BoxWrite};
use futures_util::stream;
use futures_util::{StreamExt, TryStreamExt};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::sync::watch;
use tokio::time::{sleep_until, timeout, Instant};
use tokio_util::io::ReaderStream;


/// When bytes last arrived from either side (milliseconds since `start`) and how many bytes crossed in total.
#[derive(Debug)]
pub struct Activity {
    pub start: Instant,
    pub last: AtomicU64,
    pub bytes: AtomicU64,
}


/// Why one direction stopped before its source ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PumpError {
    Read,
    Write,
    WriteTimeout,
}


pub fn new_activity() -> Activity {
    Activity {
        start: Instant::now(),
        last: AtomicU64::new(0),
        bytes: AtomicU64::new(0),
    }
}


/// Records a chunk read from either side.
pub fn touch(activity: &Activity, length: usize) {
    let elapsed = u64::try_from(activity.start.elapsed().as_millis()).unwrap_or(u64::MAX);
    activity.last.store(elapsed, Ordering::Relaxed);
    activity.bytes.fetch_add(u64::try_from(length).unwrap_or(u64::MAX), Ordering::Relaxed);
}


/// One direction: fixed-size reads, each written under `write_limit` before the next read; a source EOF shuts the writer down.
pub async fn pump(reader: BoxRead, writer: BoxWrite, activity: Arc<Activity>, write_limit: Duration) -> End {
    let folded = ReaderStream::with_capacity(reader, BUFFER_BYTES)
        .map_err(|_error| PumpError::Read)
        .try_fold(writer, |mut destination, chunk| {
            let seen = Arc::clone(&activity);
            async move {
                touch(&seen, chunk.len());
                match timeout(write_limit, destination.write_all(&chunk)).await {
                    Ok(Ok(())) => Ok(destination),
                    Ok(Err(_error)) => Err(PumpError::Write),
                    Err(_elapsed) => Err(PumpError::WriteTimeout),
                }
            }
        })
        .await;
    match folded {
        Ok(mut destination) => destination.shutdown().await.map_or(End::WriteFailed, |()| End::PeerClosed),
        Err(PumpError::Read) => End::ReadFailed,
        Err(PumpError::Write) => End::WriteFailed,
        Err(PumpError::WriteTimeout) => End::WriteTimeout,
    }
}


/// Completes when a whole `idle` passed with no byte arriving from either side.
pub async fn idle_expired(activity: Arc<Activity>, idle: Duration) -> Option<bool> {
    Box::pin(stream::unfold((), |()| {
        let watched = Arc::clone(&activity);
        async move {
            let before = watched.last.load(Ordering::Relaxed);
            sleep_until(watched.start + Duration::from_millis(before) + idle).await;
            Some((watched.last.load(Ordering::Relaxed) == before, ()))
        }
    }))
    .filter(|expired| std::future::ready(*expired))
    .next()
    .await
}


/// Copies both sessions both ways until the first leg ends or fails, the idle limit or the deadline passes or the session is cancelled; dropping the halves closes all four.
pub async fn run_copy(
    viewer: Halves,
    device: Halves,
    upstream_viewer: Halves,
    upstream_device: Halves,
    limits: &Limits,
    deadline: Deadline,
    mut cancel: watch::Receiver<bool>,
) -> Ended {
    let activity = Arc::new(new_activity());
    let write = limits.write;
    let end = tokio::select! {
        end = pump(viewer.read, upstream_viewer.write, Arc::clone(&activity), write) => end,
        end = pump(upstream_viewer.read, viewer.write, Arc::clone(&activity), write) => end,
        end = pump(device.read, upstream_device.write, Arc::clone(&activity), write) => end,
        end = pump(upstream_device.read, device.write, Arc::clone(&activity), write) => end,
        _ = idle_expired(Arc::clone(&activity), limits.idle) => End::Idle,
        () = sleep_until(deadline.at) => deadline.end,
        _ = cancel.wait_for(|cancelled| *cancelled) => End::Cancelled,
    };
    Ended {
        end,
        bytes: activity.bytes.load(Ordering::Relaxed),
    }
}
