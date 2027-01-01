use crate::limits::{admit_request, bump, count_oversized_at};
use crate::model::{
    FetchPermit, FetchRefusal, FetchRun, Identity, PackageRefusal, PackagesState, RequestKind, FETCH_DEADLINE_SECONDS, FETCH_DIGEST_CHARS,
    FETCH_FRAME_BYTES, FETCH_IDLE_SECONDS, FETCH_LOGGED_DIGEST_CHARS, FETCH_PATH, FETCH_QUEUE_FRAMES, MAX_CONCURRENT_FETCHES,
    MAX_FETCH_REQUEST_BYTES,
};
use crate::proto::{FetchRequest, PackageFrame};
use crate::services::{channel_router, guarded, identity_of};
use crate::types::{FrameReceiver, FrameSender, FrameStream, GrpcResponse, PackageSource, SharedPackages, SharedState};
use agent_command::model::MAX_PACKAGE_BYTES;
use axum::body::Body;
use axum::Router;
use futures_util::{future, stream, Stream, StreamExt};
use http::Request;
use std::collections::HashSet;
use std::convert::Infallible;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::time::{timeout, Instant};
use tonic::server::Grpc;
use tonic::Status;
use tonic_prost::ProstCodec;
use tower::service_fn;


pub const FETCH_MALFORMED_TEXT: &str = "package digest malformed";


pub const FETCH_AGENT_BUSY_TEXT: &str = "a package fetch is already running for this agent";


pub const FETCH_FULL_TEXT: &str = "too many package fetches are running";


pub const FETCH_NOT_FOUND_TEXT: &str = "package not found";


pub const FETCH_UNAVAILABLE_TEXT: &str = "package source unavailable";


pub const FETCH_FAILED_TEXT: &str = "package source failed";


pub const FETCH_OVERSIZED_TEXT: &str = "package larger than the allowed size";


pub const FETCH_IDLE_TEXT: &str = "package fetch idle too long";


pub const FETCH_DEADLINE_TEXT: &str = "package fetch deadline reached";


/// The channel router plus the fetch route; `channel_router` alone does not serve it.
pub fn packages_router(state: SharedState, packages: SharedPackages) -> Router {
    add_packages_route(channel_router(Arc::clone(&state)), state, packages)
}


/// Adds the fetch route to an existing router, so it shares every route, layer and limit of that router.
pub fn add_packages_route(router: Router, state: SharedState, packages: SharedPackages) -> Router {
    router.route_service(
        FETCH_PATH,
        service_fn(move |request| packages_route(Arc::clone(&state), Arc::clone(&packages), request)),
    )
}


/// A package state with the gateway-wide cap `MAX_CONCURRENT_FETCHES`.
pub fn new_packages(source: PackageSource) -> PackagesState {
    PackagesState {
        source,
        running: Mutex::new(HashSet::new()),
        max_concurrent: Box::new(|| MAX_CONCURRENT_FETCHES),
    }
}


/// The cap closure runs under this lock and a panic in it would poison it, but the set stays consistent, so `into_inner` is sound.
pub fn lock_running(packages: &PackagesState) -> MutexGuard<'_, HashSet<Identity>> {
    packages.running.lock().unwrap_or_else(PoisonError::into_inner)
}


impl Drop for FetchPermit {
    fn drop(&mut self) {
        lock_running(&self.packages).remove(&self.identity);
    }
}


/// Unary failures reach the caller as a response head: this counts the ones refused for size against the request bound.
pub fn count_oversized_fetch(state: &SharedState, response: GrpcResponse) -> GrpcResponse {
    if let Some(status) = Status::from_header_map(response.headers()) {
        count_oversized_at(state, &status, MAX_FETCH_REQUEST_BYTES);
    }
    response
}


pub async fn packages_route(state: SharedState, packages: SharedPackages, request: Request<Body>) -> Result<GrpcResponse, Infallible> {
    let route_state = Arc::clone(&state);
    guarded(&route_state, request, move |admitted| async move {
        let handler_state = Arc::clone(&state);
        let response = Grpc::new(ProstCodec::<PackageFrame, FetchRequest>::default())
            .max_decoding_message_size(MAX_FETCH_REQUEST_BYTES)
            .server_streaming(
                service_fn(move |fetch_request| fetch(Arc::clone(&handler_state), Arc::clone(&packages), fetch_request)),
                admitted,
            )
            .await;
        Ok(count_oversized_fetch(&state, response))
    })
    .await
}


/// Serves one package to the identity of the certificate: the request holds a digest and nothing else.
pub async fn fetch(
    state: SharedState,
    packages: SharedPackages,
    request: tonic::Request<FetchRequest>,
) -> Result<tonic::Response<FrameStream>, Status> {
    let identity = identity_of(&request)?;
    admit_request(&state, &identity, RequestKind::Control)?;
    let digest = request.get_ref().sha256.clone();
    open_fetch(state, packages, identity, &digest)
}


/// A lowercase SHA-256 hex digest, exactly.
pub fn valid_digest(digest: &str) -> bool {
    digest.len() == FETCH_DIGEST_CHARS && digest.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}


pub fn check_digest(state: &SharedState, digest: &str) -> Result<(), Status> {
    if valid_digest(digest) {
        Ok(())
    } else {
        bump(&state.counters.fetch_malformed);
        tracing::warn!("package fetch with a malformed digest refused");
        Err(Status::invalid_argument(FETCH_MALFORMED_TEXT))
    }
}


/// Takes the one fetch slot of the identity inside the gateway-wide cap, or refuses with `ResourceExhausted`, counted apart.
pub fn open_fetch_slot(state: &SharedState, packages: &SharedPackages, identity: &Identity) -> Result<FetchPermit, Status> {
    let outcome = {
        let mut running = lock_running(packages);
        if running.contains(identity) {
            Err(FetchRefusal::AgentBusy)
        } else if running.len() >= (packages.max_concurrent)() {
            Err(FetchRefusal::GatewayFull)
        } else {
            running.insert(identity.clone());
            Ok(())
        }
    };
    outcome
        .map(|()| FetchPermit {
            packages: Arc::clone(packages),
            identity: identity.clone(),
        })
        .map_err(|refusal| refuse_slot(state, identity, refusal))
}


pub fn refuse_slot(state: &SharedState, identity: &Identity, refusal: FetchRefusal) -> Status {
    let (counter, text) = match refusal {
        FetchRefusal::AgentBusy => (&state.counters.fetch_agent_limited, FETCH_AGENT_BUSY_TEXT),
        FetchRefusal::GatewayFull => (&state.counters.fetch_capped, FETCH_FULL_TEXT),
    };
    bump(counter);
    tracing::warn!(tenant = %identity.tenant, agent = %identity.agent_id, ?refusal, "package fetch slot refused");
    Status::resource_exhausted(text)
}


pub fn refuse_source(state: &SharedState, refusal: PackageRefusal) -> Status {
    match refusal {
        PackageRefusal::NotFound => {
            bump(&state.counters.fetch_not_found);
            Status::not_found(FETCH_NOT_FOUND_TEXT)
        }
        PackageRefusal::Unavailable => {
            bump(&state.counters.fetch_source_failed);
            tracing::warn!("package source unavailable, fetch refused");
            Status::unavailable(FETCH_UNAVAILABLE_TEXT)
        }
    }
}


/// Checks the digest, takes the slot, opens the source and starts the pump that feeds the frames; the slot lives until the pump ends.
pub fn open_fetch(state: SharedState, packages: SharedPackages, identity: Identity, digest: &str) -> Result<tonic::Response<FrameStream>, Status> {
    check_digest(&state, digest)?;
    let permit = open_fetch_slot(&state, &packages, &identity)?;
    let source = (packages.source)(digest).map_err(|refusal| refuse_source(&state, refusal))?;
    let shown: String = digest.chars().take(FETCH_LOGGED_DIGEST_CHARS).collect();
    tracing::info!(agent = %identity.agent_id, digest = %shown, "package fetch started");
    let (sender, receiver) = tokio::sync::mpsc::channel(FETCH_QUEUE_FRAMES);
    let run = FetchRun {
        source,
        sent: 0,
        deadline: Instant::now() + Duration::from_secs(FETCH_DEADLINE_SECONDS),
        finished: false,
        state,
    };
    tokio::spawn(async move {
        let outbox = sender;
        let _held = permit;
        pump(run, outbox.clone()).await;
    });
    Ok(tonic::Response::new(received(receiver)))
}


/// The wait for one step: the idle bound, cut short by the end of the whole stream.
pub fn fetch_wait(deadline: Instant) -> Duration {
    Duration::from_secs(FETCH_IDLE_SECONDS).min(deadline.saturating_duration_since(Instant::now()))
}


/// Feeds the frames of the run to the connection until the source ends, an error is sent, or the client stops taking frames.
pub async fn pump(run: FetchRun, outbox: FrameSender) {
    let state = Arc::clone(&run.state);
    let sent_state = Arc::clone(&state);
    let deadline = run.deadline;
    stream::unfold(run, next_chunk)
        .flat_map(into_frames)
        .then(move |frame| send_frame(outbox.clone(), deadline, Arc::clone(&sent_state), frame))
        .take_while(|delivered| future::ready(*delivered))
        .for_each(|_delivered| future::ready(()))
        .await;
    bump(&state.counters.fetch_served);
}


pub fn into_frames(chunk: Result<Vec<u8>, Status>) -> impl Stream<Item = Result<PackageFrame, Status>> {
    let frames: Vec<Result<PackageFrame, Status>> = match chunk {
        Ok(bytes) => bytes
            .chunks(FETCH_FRAME_BYTES)
            .map(|part| Ok(PackageFrame { data: part.to_vec() }))
            .collect(),
        Err(status) => vec![Err(status)],
    };
    stream::iter(frames)
}


/// Whether the frame was taken by the connection; a client that takes none for the idle bound ends the fetch.
pub async fn send_frame(outbox: FrameSender, deadline: Instant, state: SharedState, frame: Result<PackageFrame, Status>) -> bool {
    match timeout(fetch_wait(deadline), outbox.send(frame)).await {
        Ok(sent) => sent.is_ok(),
        Err(_elapsed) => {
            bump(&state.counters.fetch_send_timeouts);
            tracing::warn!("package fetch client took no frame in time, fetch ended");
            false
        }
    }
}


pub fn received(receiver: FrameReceiver) -> FrameStream {
    Box::pin(stream::unfold(receiver, |mut inbox| async move {
        inbox.recv().await.map(|frame| (frame, inbox))
    }))
}


/// One chunk of the source under the idle and total bounds and the size cap; the first failure is the last item.
pub async fn next_chunk(mut run: FetchRun) -> Option<(Result<Vec<u8>, Status>, FetchRun)> {
    if run.finished {
        None
    } else {
        let wait = fetch_wait(run.deadline);
        let next = timeout(wait, run.source.next()).await;
        match next {
            Err(_elapsed) => {
                let status = timeout_status(&run);
                Some(end_with(run, status))
            }
            Ok(None) => None,
            Ok(Some(Err(error))) => {
                let kind = error.kind();
                tracing::warn!(?kind, "package source failed mid-stream");
                bump(&run.state.counters.fetch_source_failed);
                Some(end_with(run, Status::unavailable(FETCH_FAILED_TEXT)))
            }
            Ok(Some(Ok(chunk))) => {
                let total = run.sent.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
                if total > MAX_PACKAGE_BYTES {
                    bump(&run.state.counters.fetch_oversized);
                    tracing::warn!("package source gave more than the allowed size, fetch ended");
                    Some(end_with(run, Status::failed_precondition(FETCH_OVERSIZED_TEXT)))
                } else {
                    run.sent = total;
                    Some((Ok(chunk), run))
                }
            }
        }
    }
}


pub fn end_with(mut run: FetchRun, status: Status) -> (Result<Vec<u8>, Status>, FetchRun) {
    run.finished = true;
    (Err(status), run)
}


/// The total deadline when it has passed, else the idle bound.
pub fn timeout_status(run: &FetchRun) -> Status {
    if Instant::now() >= run.deadline {
        bump(&run.state.counters.fetch_deadlines);
        tracing::warn!("package fetch deadline reached, fetch ended");
        Status::deadline_exceeded(FETCH_DEADLINE_TEXT)
    } else {
        bump(&run.state.counters.fetch_idle_timeouts);
        tracing::warn!("package source idle too long, fetch ended");
        Status::deadline_exceeded(FETCH_IDLE_TEXT)
    }
}
