use crate::client::ready_grpc;
use crate::error::{ChannelError, FetchError};
use crate::model::{
    FetchLimits, FetchPlatform, Receiving, Staged, StagedGuard, StagingDir, FETCH_DEADLINE_SECONDS, FETCH_FRAME_BYTES, FETCH_FRAME_OVERHEAD_BYTES,
    FETCH_IDLE_SECONDS, FETCH_PATH, FREE_SPACE_MARGIN_BYTES,
};
use crate::packages::valid_digest;
use crate::proto::{FetchRequest, PackageFrame};
use crate::types::DialFn;
use agent_command::model::MAX_PACKAGE_BYTES;
use data_encoding::HEXLOWER;
use futures_util::{stream, StreamExt, TryStreamExt};
use http::uri::PathAndQuery;
use ring::digest::{Context, SHA256};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::{timeout, Instant};
use tonic::{Code, Status, Streaming};
use tonic_prost::ProstCodec;


/// The production bounds: `FETCH_IDLE_SECONDS` for each wait and `FETCH_DEADLINE_SECONDS` for the whole fetch.
pub fn fetch_limits() -> FetchLimits {
    FetchLimits {
        idle: Duration::from_secs(FETCH_IDLE_SECONDS),
        total: Duration::from_secs(FETCH_DEADLINE_SECONDS),
    }
}


/// Fetches the package `sha256` of `size` bytes over its own connection from `dial` into `dir`, started at `now`; see `fetch_with_limits`.
pub async fn fetch_package(dial: &DialFn, platform: &FetchPlatform, sha256: &str, size: u64, dir: &Path, now: Instant) -> Result<Staged, FetchError> {
    fetch_with_limits(dial, platform, &fetch_limits(), sha256, size, dir, now).await
}


/// The staged file is created exclusively after the stream opened, written and hashed as frames arrive, and removed on every failure and on cancellation.
pub async fn fetch_with_limits(
    dial: &DialFn,
    platform: &FetchPlatform,
    limits: &FetchLimits,
    sha256: &str,
    size: u64,
    dir: &Path,
    now: Instant,
) -> Result<Staged, FetchError> {
    check_request(sha256, size)?;
    let staging = Arc::new((platform.open_dir)(dir)?);
    check_free_space(platform, &staging, size)?;
    let deadline = now + limits.total;
    let frames = open_frames(dial, limits.idle, deadline, sha256).await?;
    let file = (platform.create_file)(&staging, sha256)?;
    let guard = StagedGuard {
        dir: Arc::clone(&staging),
        name: sha256.to_owned(),
        remove: platform.remove_file,
        keep: false,
    };
    let start = Receiving {
        file,
        hasher: Context::new(&SHA256),
        received: 0,
    };
    let arrived = receive(frames, start, size, limits.idle, deadline).await?;
    finish(arrived, sha256, size, &staging)?;
    commit(guard);
    Ok(Staged {
        path: staging.path.join(sha256),
        sha256: sha256.to_owned(),
        size,
    })
}


pub fn commit(mut guard: StagedGuard) {
    guard.keep = true;
}


impl Drop for StagedGuard {
    fn drop(&mut self) {
        if !self.keep {
            if let Err(error) = (self.remove)(&self.dir, &self.name) {
                let kind = error.kind();
                tracing::warn!(?kind, "staged package file could not be removed");
            }
        }
    }
}


/// The digest grammar of the server and the package cap, before any I/O.
pub fn check_request(sha256: &str, size: u64) -> Result<(), FetchError> {
    if !valid_digest(sha256) {
        Err(FetchError::BadDigest)
    } else if size > MAX_PACKAGE_BYTES {
        Err(FetchError::TooLarge)
    } else {
        Ok(())
    }
}


/// The directory must hold `size` plus `FREE_SPACE_MARGIN_BYTES` before the first byte.
pub fn check_free_space(platform: &FetchPlatform, staging: &StagingDir, size: u64) -> Result<(), FetchError> {
    let available = (platform.free_bytes)(staging)?;
    let needed = size.saturating_add(FREE_SPACE_MARGIN_BYTES);
    if available < needed {
        Err(FetchError::FreeSpace { available, needed })
    } else {
        Ok(())
    }
}


/// The wait for one step: the idle bound, cut short by the end of the whole fetch.
pub fn step_wait(idle: Duration, deadline: Instant) -> Duration {
    idle.min(deadline.saturating_duration_since(Instant::now()))
}


/// A timer that fired: the total deadline when it has passed, else the idle bound.
pub fn timed_out(deadline: Instant) -> FetchError {
    if Instant::now() >= deadline {
        FetchError::Deadline
    } else {
        FetchError::Idle
    }
}


/// Checked before every read, so frames that are always ready cannot outrun the total deadline.
pub fn ensure_time(deadline: Instant) -> Result<(), FetchError> {
    if Instant::now() >= deadline {
        Err(FetchError::Deadline)
    } else {
        Ok(())
    }
}


/// Only the code of a peer status survives: its text is never kept; the codec's size refusal (`OutOfRange`) is a named frame refusal.
pub fn status_failure(status: Status) -> FetchError {
    let code = status.code();
    tracing::warn!(?code, "package fetch ended by the gateway");
    if code == Code::OutOfRange {
        FetchError::FrameTooLarge
    } else {
        FetchError::Refused(code)
    }
}


pub fn connect_failed(cause: ChannelError) -> FetchError {
    let kind = cause_kind(&cause);
    tracing::warn!(kind, "package connection could not be opened");
    FetchError::Connect
}


/// A fixed word for the failure of the connection: the cause text can hold peer bytes.
pub fn cause_kind(cause: &ChannelError) -> &'static str {
    match cause {
        ChannelError::Status(_) => "status",
        _ => "transport",
    }
}


/// Dials the connection of this fetch and opens the stream under one wait.
pub async fn open_frames(dial: &DialFn, idle: Duration, deadline: Instant, sha256: &str) -> Result<Streaming<PackageFrame>, FetchError> {
    ensure_time(deadline)?;
    timeout(step_wait(idle, deadline), request_stream(dial, sha256))
        .await
        .map_err(|_elapsed| timed_out(deadline))?
}


pub async fn request_stream(dial: &DialFn, sha256: &str) -> Result<Streaming<PackageFrame>, FetchError> {
    let channel = dial().await.map_err(connect_failed)?;
    let ready = ready_grpc(channel).await.map_err(connect_failed)?;
    let mut grpc = ready.max_decoding_message_size(FETCH_FRAME_BYTES + FETCH_FRAME_OVERHEAD_BYTES);
    let response = grpc
        .server_streaming(
            tonic::Request::new(FetchRequest { sha256: sha256.to_owned() }),
            PathAndQuery::from_static(FETCH_PATH),
            ProstCodec::<FetchRequest, PackageFrame>::default(),
        )
        .await
        .map_err(status_failure)?;
    Ok(response.into_inner())
}


/// One frame under the idle and total bounds; `None` is the end of the stream.
pub async fn read_frame(frames: &mut Streaming<PackageFrame>, idle: Duration, deadline: Instant) -> Result<Option<PackageFrame>, FetchError> {
    ensure_time(deadline)?;
    let next = timeout(step_wait(idle, deadline), frames.message())
        .await
        .map_err(|_elapsed| timed_out(deadline))?;
    next.map_err(status_failure)
}


/// Frames are never empty and a frame carries at least one byte, so `size + 1` reads cover every valid stream.
pub fn read_cap(size: u64) -> usize {
    usize::try_from(size.saturating_add(1)).unwrap_or(usize::MAX)
}


pub async fn receive(
    frames: Streaming<PackageFrame>,
    start: Receiving,
    size: u64,
    idle: Duration,
    deadline: Instant,
) -> Result<Receiving, FetchError> {
    stream::try_unfold(frames, move |mut open| async move {
        let next = read_frame(&mut open, idle, deadline).await?;
        Ok::<_, FetchError>(next.map(|frame| (frame, open)))
    })
    .take(read_cap(size))
    .try_fold(start, move |state, frame| async move { take_frame(state, &frame, size) })
    .await
}


/// Writes and hashes one frame; the first byte over `size` ends the fetch before it is written.
pub fn take_frame(mut state: Receiving, frame: &PackageFrame, size: u64) -> Result<Receiving, FetchError> {
    let length = u64::try_from(frame.data.len()).unwrap_or(u64::MAX);
    if frame.data.is_empty() {
        Err(FetchError::EmptyFrame)
    } else if state.received.saturating_add(length) > size {
        Err(FetchError::Oversize)
    } else {
        state.file.write_all(&frame.data)?;
        state.hasher.update(&frame.data);
        state.received += length;
        Ok(state)
    }
}


/// The declared size and the digest of the bytes written decide, never the status of the stream; then the file and the directory are synced.
pub fn finish(state: Receiving, sha256: &str, size: u64, staging: &StagingDir) -> Result<(), FetchError> {
    let received = state.received;
    let actual = HEXLOWER.encode(state.hasher.finish().as_ref());
    if received != size {
        Err(FetchError::Short { received })
    } else if actual != sha256 {
        Err(FetchError::DigestMismatch)
    } else {
        state.file.sync_all()?;
        staging.handle.sync_all()?;
        Ok(())
    }
}
