use crate::limits::{admit_request, bump, count_oversized_at};
use crate::model::{
    DesktopPermit, DesktopRefusal, Identity, RequestKind, ServerState, DESKTOP_PATH, DESKTOP_RELAY_SECONDS, MAX_DESKTOP_CLAIM_MESSAGE_BYTES,
};
use crate::proto::{DesktopClaim, DesktopReply};
use crate::services::{channel_router, guarded, identity_of};
use crate::types::{GrpcResponse, SharedDesktop, SharedState};
use agent_command::desktop_claim::{MAX_DESKTOP_CLAIM_BYTES, MAX_DESKTOP_REPLY_BYTES};
use axum::body::Body;
use axum::Router;
use http::Request;
use std::collections::HashSet;
use std::convert::Infallible;
use std::sync::{Arc, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::time::timeout;
use tonic::server::Grpc;
use tonic::Status;
use tonic_prost::ProstCodec;
use tower::service_fn;


pub const DESKTOP_MALFORMED_TEXT: &str = "malformed desktop claim";


pub const DESKTOP_BUSY_TEXT: &str = "a desktop claim is already running for this agent";


pub const DESKTOP_FULL_TEXT: &str = "too many desktop claims are running";


pub const DESKTOP_UNAVAILABLE_TEXT: &str = "desktop claim unavailable";


/// The channel router plus the claim route; `channel_router` alone does not serve it.
pub fn desktop_router(state: SharedState, desktop: SharedDesktop) -> Router {
    add_desktop_route(channel_router(Arc::clone(&state)), state, desktop)
}


/// Adds the claim route to an existing router, so it shares every route, layer and limit of that router.
pub fn add_desktop_route(router: Router, state: SharedState, desktop: SharedDesktop) -> Router {
    router.route_service(
        DESKTOP_PATH,
        service_fn(move |request| desktop_route(Arc::clone(&state), Arc::clone(&desktop), request)),
    )
}


/// No code holding the lock can panic, so a poisoned lock still guards consistent data.
pub fn lock_relaying(desktop: &SharedDesktop) -> MutexGuard<'_, HashSet<Identity>> {
    desktop.running.lock().unwrap_or_else(PoisonError::into_inner)
}


impl Drop for DesktopPermit {
    fn drop(&mut self) {
        lock_relaying(&self.desktop).remove(&self.identity);
    }
}


pub fn request_identity(request: &Request<Body>) -> Result<Identity, Status> {
    request
        .extensions()
        .get::<Identity>()
        .cloned()
        .ok_or_else(|| Status::unauthenticated("no verified agent identity"))
}


/// Takes the one claim slot of the identity inside the gateway-wide cap, or refuses with `ResourceExhausted`, counted apart.
pub fn open_desktop_slot(state: &ServerState, desktop: &SharedDesktop, identity: &Identity) -> Result<DesktopPermit, Status> {
    let outcome = {
        let mut running = lock_relaying(desktop);
        if running.contains(identity) {
            Err(DesktopRefusal::AgentBusy)
        } else if running.len() >= desktop.max_concurrent {
            Err(DesktopRefusal::GatewayFull)
        } else {
            running.insert(identity.clone());
            Ok(())
        }
    };
    outcome
        .map(|()| DesktopPermit {
            desktop: Arc::clone(desktop),
            identity: identity.clone(),
        })
        .map_err(|refusal| refuse_slot(state, identity, refusal))
}


pub fn refuse_slot(state: &ServerState, identity: &Identity, refusal: DesktopRefusal) -> Status {
    let (counter, text) = match refusal {
        DesktopRefusal::AgentBusy => (&state.counters.desktop_relay_busy, DESKTOP_BUSY_TEXT),
        DesktopRefusal::GatewayFull => (&state.counters.desktop_relay_capped, DESKTOP_FULL_TEXT),
    };
    bump(counter);
    tracing::warn!(tenant = %identity.tenant, agent = %identity.agent_id, ?refusal, "desktop claim slot refused");
    Status::resource_exhausted(text)
}


/// The identity, the request rate once and the relay slot, all before tonic decodes any byte of the body.
pub fn enter_claim(state: &ServerState, desktop: &SharedDesktop, request: &Request<Body>) -> Result<DesktopPermit, Status> {
    let identity = request_identity(request)?;
    admit_request(state, &identity, RequestKind::Control)?;
    open_desktop_slot(state, desktop, &identity)
}


/// Unary failures reach the caller as a response head: this counts the ones refused for size against the message bound.
pub fn count_oversized_claim(state: &SharedState, response: GrpcResponse) -> GrpcResponse {
    if let Some(status) = Status::from_header_map(response.headers()) {
        count_oversized_at(state, &status, MAX_DESKTOP_CLAIM_MESSAGE_BYTES);
    }
    response
}


pub async fn serve_claim(state: SharedState, desktop: SharedDesktop, admitted: Request<Body>) -> GrpcResponse {
    let handler_state = Arc::clone(&state);
    let response = Grpc::new(ProstCodec::<DesktopReply, DesktopClaim>::default())
        .max_decoding_message_size(MAX_DESKTOP_CLAIM_MESSAGE_BYTES)
        .unary(
            service_fn(move |claim| claim_desktop(Arc::clone(&handler_state), Arc::clone(&desktop), claim)),
            admitted,
        )
        .await;
    count_oversized_claim(&state, response)
}


pub async fn desktop_route(state: SharedState, desktop: SharedDesktop, request: Request<Body>) -> Result<GrpcResponse, Infallible> {
    let route_state = Arc::clone(&state);
    guarded(&route_state, request, move |admitted| async move {
        match enter_claim(&state, &desktop, &admitted) {
            Ok(_permit) => Ok(serve_claim(Arc::clone(&state), desktop, admitted).await),
            Err(status) => Ok(status.into_http()),
        }
    })
    .await
}


/// The claim is an opaque blob: only its size is looked at here, the platform decides everything else.
pub fn checked_claim(state: &ServerState, claim: Vec<u8>) -> Result<Vec<u8>, Status> {
    if (1..=MAX_DESKTOP_CLAIM_BYTES).contains(&claim.len()) {
        Ok(claim)
    } else {
        bump(&state.counters.desktop_malformed);
        tracing::warn!("desktop claim malformed, refused");
        Err(Status::invalid_argument(DESKTOP_MALFORMED_TEXT))
    }
}


pub fn relay_failure(state: &ServerState, identity: &Identity) -> Status {
    bump(&state.counters.desktop_relay_failed);
    tracing::warn!(tenant = %identity.tenant, agent = %identity.agent_id, "desktop claim relay failed");
    Status::unavailable(DESKTOP_UNAVAILABLE_TEXT)
}


pub fn checked_reply(state: &ServerState, identity: &Identity, reply: Vec<u8>) -> Result<Vec<u8>, Status> {
    if reply.len() > MAX_DESKTOP_REPLY_BYTES {
        bump(&state.counters.desktop_reply_oversized);
        tracing::warn!(tenant = %identity.tenant, agent = %identity.agent_id, "desktop claim reply above the bound dropped");
        Err(Status::unavailable(DESKTOP_UNAVAILABLE_TEXT))
    } else {
        Ok(reply)
    }
}


/// The relay call under its own deadline; its error never reaches the status.
pub async fn relay_claim(state: &ServerState, desktop: &SharedDesktop, identity: Identity, claim: Vec<u8>) -> Result<Vec<u8>, Status> {
    let reported = identity.clone();
    let answered = timeout(Duration::from_secs(DESKTOP_RELAY_SECONDS), (desktop.relay)(identity, claim)).await;
    let reply = answered
        .map_err(|_elapsed| relay_failure(state, &reported))?
        .map_err(|_failed| relay_failure(state, &reported))?;
    checked_reply(state, &reported, reply)
}


/// Checks in order: identity, size of the decoded claim, then the relay; the identity is the one the connection attached.
pub async fn claim_desktop(
    state: SharedState,
    desktop: SharedDesktop,
    request: tonic::Request<DesktopClaim>,
) -> Result<tonic::Response<DesktopReply>, Status> {
    let identity = identity_of(&request)?;
    let claim = checked_claim(&state, request.into_inner().claim)?;
    let reply = relay_claim(&state, &desktop, identity, claim).await?;
    bump(&state.counters.desktop_relayed);
    Ok(tonic::Response::new(DesktopReply { reply }))
}
