use crate::commands::MAX_ENVELOPE_FILE_BYTES;
use crate::error::SinkRefusal;
use crate::limits::{admit_request, bounded_text, bump, check_claim, count_oversized, digest_text, open_slot, open_stream};
use crate::model::{
    Identity, PushSession, RequestKind, SlotKind, Subscription, EVENTS_PATH, HEARTBEAT_PATH, MAX_SUBSCRIBE_ENVELOPES, REPORT_PATH, SUBSCRIBE_PATH,
    SUBSCRIBE_STREAM_SECONDS,
};
use crate::presence::{checked_version, record_beat};
use crate::proto::{BeatReply, BeatRequest, CommandEnvelope, CommandReport, EventAck, EventBatch, ReportReply, SubscribeRequest};
use crate::settings::settings_of;
use crate::types::{AckStream, BoxError, EnvelopeStream, GrpcResponse, SharedState};
use axum::body::Body;
use axum::Router;
use futures_util::{future, Stream, StreamExt};
use http::Request;
use std::convert::Infallible;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::time::{sleep, timeout};
use tonic::server::Grpc;
use tonic::{Status, Streaming};
use tonic_prost::ProstCodec;
use tower::service_fn;


/// One route per RPC; every route shares `state` (bounds, counters, sink, command source).
pub fn channel_router(state: SharedState) -> Router {
    let events = Arc::clone(&state);
    let subscribe = Arc::clone(&state);
    let report = Arc::clone(&state);
    Router::new()
        .route_service(HEARTBEAT_PATH, service_fn(move |request| heartbeat_route(Arc::clone(&state), request)))
        .route_service(EVENTS_PATH, service_fn(move |request| events_route(Arc::clone(&events), request)))
        .route_service(
            SUBSCRIBE_PATH,
            service_fn(move |request| subscribe_route(Arc::clone(&subscribe), request)),
        )
        .route_service(REPORT_PATH, service_fn(move |request| report_route(Arc::clone(&report), request)))
}


/// Unary failures reach the caller as a response head: this counts the ones refused for size.
pub fn count_oversized_response(state: &SharedState, response: GrpcResponse) -> GrpcResponse {
    if let Some(status) = Status::from_header_map(response.headers()) {
        count_oversized(state, &status);
    }
    response
}


/// Runs one RPC under the agent in-flight bound and the request timeout; both apply before any body is read.
pub async fn guarded<Run, Handled>(state: &SharedState, request: Request<Body>, run: Run) -> Result<GrpcResponse, Infallible>
where
    Run: FnOnce(Request<Body>) -> Handled,
    Handled: Future<Output = Result<GrpcResponse, Infallible>>,
{
    let admitted = request
        .extensions()
        .get::<Identity>()
        .cloned()
        .ok_or_else(|| Status::unauthenticated("no verified agent identity"))
        .and_then(|identity| open_slot(state, &identity, SlotKind::Inflight));
    match admitted {
        Ok(permit) => {
            let limit = Duration::from_secs(settings_of(state).request_timeout_seconds);
            let outcome = timeout(limit, run(request)).await;
            drop(permit);
            outcome.unwrap_or_else(|_elapsed| Ok(timed_out(state)))
        }
        Err(status) => Ok(status.into_http()),
    }
}


pub fn timed_out(state: &SharedState) -> GrpcResponse {
    bump(&state.counters.timed_out);
    tracing::warn!(seconds = settings_of(state).request_timeout_seconds, "agent request timed out, refused");
    Status::deadline_exceeded("request timed out").into_http()
}


pub async fn heartbeat_route(state: SharedState, request: Request<Body>) -> Result<GrpcResponse, Infallible> {
    let route_state = Arc::clone(&state);
    guarded(&route_state, request, move |admitted| async move {
        let handler_state = Arc::clone(&state);
        let response = Grpc::new(ProstCodec::<BeatReply, BeatRequest>::default())
            .max_decoding_message_size(settings_of(&state).max_message_bytes)
            .unary(service_fn(move |beat_request| beat(Arc::clone(&handler_state), beat_request)), admitted)
            .await;
        Ok(count_oversized_response(&state, response))
    })
    .await
}


pub async fn events_route(state: SharedState, request: Request<Body>) -> Result<GrpcResponse, Infallible> {
    let route_state = Arc::clone(&state);
    guarded(&route_state, request, move |admitted| async move {
        Ok(Grpc::new(ProstCodec::<EventAck, EventBatch>::default())
            .max_decoding_message_size(settings_of(&state).max_message_bytes)
            .streaming(service_fn(move |push_request| push(Arc::clone(&state), push_request)), admitted)
            .await)
    })
    .await
}


pub async fn subscribe_route(state: SharedState, request: Request<Body>) -> Result<GrpcResponse, Infallible> {
    let route_state = Arc::clone(&state);
    guarded(&route_state, request, move |admitted| async move {
        let handler_state = Arc::clone(&state);
        let response = Grpc::new(ProstCodec::<CommandEnvelope, SubscribeRequest>::default())
            .max_decoding_message_size(settings_of(&state).max_message_bytes)
            .server_streaming(
                service_fn(move |subscribe_request| subscribe(Arc::clone(&handler_state), subscribe_request)),
                admitted,
            )
            .await;
        Ok(count_oversized_response(&state, response))
    })
    .await
}


pub async fn report_route(state: SharedState, request: Request<Body>) -> Result<GrpcResponse, Infallible> {
    let route_state = Arc::clone(&state);
    guarded(&route_state, request, move |admitted| async move {
        let handler_state = Arc::clone(&state);
        let response = Grpc::new(ProstCodec::<ReportReply, CommandReport>::default())
            .max_decoding_message_size(settings_of(&state).max_message_bytes)
            .unary(
                service_fn(move |report_request| report(Arc::clone(&handler_state), report_request)),
                admitted,
            )
            .await;
        Ok(count_oversized_response(&state, response))
    })
    .await
}


/// The identity attached by the connection after the handshake; a request without one is refused.
pub fn identity_of<Message>(request: &tonic::Request<Message>) -> Result<Identity, Status> {
    request
        .extensions()
        .get::<Identity>()
        .cloned()
        .ok_or_else(|| Status::unauthenticated("no verified agent identity"))
}


/// Answers with the identity taken from the certificate and the heartbeat interval; the request may only repeat that identity.
pub async fn beat(state: SharedState, request: tonic::Request<BeatRequest>) -> Result<tonic::Response<BeatReply>, Status> {
    let identity = identity_of(&request)?;
    admit_request(&state, &identity, RequestKind::Control)?;
    check_claim(&state, &identity, &request.get_ref().tenant, &request.get_ref().agent_id)?;
    record_beat(&state, &identity, Instant::now());
    if let Some(tell) = &state.beats {
        tell(&identity, checked_version(&request.get_ref().agent_version));
    }
    Ok(tonic::Response::new(BeatReply {
        tenant: identity.tenant,
        agent_id: identity.agent_id,
        interval_seconds: settings_of(&state).heartbeat_interval_seconds,
    }))
}


/// Opens the acknowledgement stream: one `EventAck` per batch, written only after the sink accepted that batch.
pub async fn push(state: SharedState, request: tonic::Request<Streaming<EventBatch>>) -> Result<tonic::Response<AckStream>, Status> {
    let identity = identity_of(&request);
    open_push(state, identity, request.into_inner())
}


pub fn open_push(
    state: SharedState,
    identity: Result<Identity, Status>,
    inbound: impl Stream<Item = Result<EventBatch, Status>> + Send + 'static,
) -> Result<tonic::Response<AckStream>, Status> {
    let verified = identity?;
    admit_request(&state, &verified, RequestKind::Control)?;
    let permit = open_stream(&state, &verified)?;
    let session = Arc::new(PushSession {
        state,
        identity: verified,
        permit,
    });
    let acknowledgements = inbound.then(move |received| acknowledge(Arc::clone(&session), received));
    Ok(tonic::Response::new(Box::pin(acknowledgements)))
}


/// The first refusal or sink failure ends the stream with its status, so no later batch is acknowledged.
pub async fn acknowledge(session: Arc<PushSession>, received: Result<EventBatch, Status>) -> Result<EventAck, Status> {
    let state = &session.state;
    let batch = received.inspect_err(|status| count_oversized(state, status))?;
    admit_request(state, &session.identity, RequestKind::Events)?;
    check_claim(state, &session.identity, &batch.tenant, &batch.agent_id)?;
    let sequence = batch.sequence;
    (state.events)(session.identity.clone(), batch).await.map_err(sink_failure)?;
    bump(&state.counters.events_acknowledged);
    Ok(EventAck { sequence })
}


/// The same status whatever the sink refused; a `SinkRefusal` was already told by the sink, any other error warns each time.
pub fn sink_failure(error: BoxError) -> Status {
    if error.downcast_ref::<SinkRefusal>().is_none() {
        tracing::warn!(%error, "event sink refused a batch, nothing acknowledged");
    }
    Status::unavailable("event batch not stored")
}


/// True when the envelope fits `MAX_ENVELOPE_FILE_BYTES`; a larger one is counted and logged by size only.
pub fn within_size(state: &SharedState, envelope: &[u8]) -> bool {
    let size = envelope.len();
    let fits = u64::try_from(size).is_ok_and(|bytes| bytes <= MAX_ENVELOPE_FILE_BYTES);
    if !fits {
        bump(&state.counters.envelopes_oversized);
        tracing::warn!(size, "command envelope too large, dropped");
    }
    fits
}


/// Streams the envelope bytes of the injected source, at most `MAX_SUBSCRIBE_ENVELOPES` of at most `MAX_ENVELOPE_FILE_BYTES` and for at most `SUBSCRIBE_STREAM_SECONDS` whatever wait is asked; the agent verifies each one.
pub async fn subscribe(state: SharedState, request: tonic::Request<SubscribeRequest>) -> Result<tonic::Response<EnvelopeStream>, Status> {
    let identity = identity_of(&request)?;
    admit_request(&state, &identity, RequestKind::Control)?;
    check_claim(&state, &identity, &request.get_ref().tenant, &request.get_ref().agent_id)?;
    let permit = open_stream(&state, &identity)?;
    let counted = Arc::clone(&state);
    let wait = request.get_ref().wait_seconds > 0;
    let envelopes = (state.commands)(Subscription { identity, wait })
        .take(MAX_SUBSCRIBE_ENVELOPES)
        .filter(move |envelope| future::ready(within_size(&counted, envelope)))
        .take_until(sleep(Duration::from_secs(SUBSCRIBE_STREAM_SECONDS)))
        .map(move |envelope| {
            tracing::info!(agent = %permit.identity.agent_id, "command envelope delivered");
            Ok(CommandEnvelope { envelope })
        });
    Ok(tonic::Response::new(Box::pin(envelopes)))
}


/// Records the agent verdict on one envelope: counted and logged with the digest and the reason only.
pub async fn report(state: SharedState, request: tonic::Request<CommandReport>) -> Result<tonic::Response<ReportReply>, Status> {
    let identity = identity_of(&request)?;
    admit_request(&state, &identity, RequestKind::Control)?;
    let verdict = request.get_ref();
    check_claim(&state, &identity, &verdict.tenant, &verdict.agent_id)?;
    let counter = if verdict.accepted {
        &state.counters.commands_accepted
    } else {
        &state.counters.commands_refused
    };
    bump(counter);
    let digest = digest_text(&verdict.envelope_digest);
    let reason = bounded_text(&verdict.reason);
    tracing::info!(agent = %identity.agent_id, ?digest, accepted = verdict.accepted, ?reason, "command verdict reported");
    Ok(tonic::Response::new(ReportReply {}))
}
