use crate::desktop::request_identity;
use crate::limits::{admit_request, bump, count_oversized_at};
use crate::model::{
    DesktopRefusal, Identity, RequestKind, ServerState, ShellClaimPermit, MAX_SHELL_CLAIM_MESSAGE_BYTES, SHELL_CLAIM_PATH, SHELL_CLAIM_RELAY_SECONDS,
};
use crate::proto::{ShellClaimReply, ShellClaimRequest};
use crate::services::{channel_router, guarded, identity_of};
use crate::types::{GrpcResponse, SharedShellClaim, SharedState};
use agent_command::shell_claim::{MAX_SHELL_CLAIM_BYTES, MAX_SHELL_REPLY_BYTES};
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


pub const SHELL_CLAIM_MALFORMED_TEXT: &str = "malformed shell claim";


pub const SHELL_CLAIM_BUSY_TEXT: &str = "a shell claim is already running for this agent";


pub const SHELL_CLAIM_FULL_TEXT: &str = "too many shell claims are running";


pub const SHELL_CLAIM_UNAVAILABLE_TEXT: &str = "shell claim unavailable";


/// The channel router plus the shell claim route; `channel_router` alone does not serve it.
pub fn shell_claim_router(state: SharedState, shell_claim: SharedShellClaim) -> Router {
    add_shell_claim_route(channel_router(Arc::clone(&state)), state, shell_claim)
}


/// Adds the shell claim route to an existing router, so it shares every route, layer and limit of that router.
pub fn add_shell_claim_route(router: Router, state: SharedState, shell_claim: SharedShellClaim) -> Router {
    router.route_service(
        SHELL_CLAIM_PATH,
        service_fn(move |request| shell_claim_route(Arc::clone(&state), Arc::clone(&shell_claim), request)),
    )
}


/// No code holding the lock can panic, so a poisoned lock still guards consistent data.
pub fn lock_claiming(shell_claim: &SharedShellClaim) -> MutexGuard<'_, HashSet<Identity>> {
    shell_claim.running.lock().unwrap_or_else(PoisonError::into_inner)
}


impl Drop for ShellClaimPermit {
    fn drop(&mut self) {
        lock_claiming(&self.shell_claim).remove(&self.identity);
    }
}


/// Takes the one claim slot of the identity inside the gateway-wide cap, or refuses with `ResourceExhausted`, counted apart.
pub fn open_shell_claim_slot(state: &ServerState, shell_claim: &SharedShellClaim, identity: &Identity) -> Result<ShellClaimPermit, Status> {
    let outcome = {
        let mut running = lock_claiming(shell_claim);
        if running.contains(identity) {
            Err(DesktopRefusal::AgentBusy)
        } else if running.len() >= shell_claim.max_concurrent {
            Err(DesktopRefusal::GatewayFull)
        } else {
            running.insert(identity.clone());
            Ok(())
        }
    };
    outcome
        .map(|()| ShellClaimPermit {
            shell_claim: Arc::clone(shell_claim),
            identity: identity.clone(),
        })
        .map_err(|refusal| refuse_shell_claim_slot(state, identity, refusal))
}


pub fn refuse_shell_claim_slot(state: &ServerState, identity: &Identity, refusal: DesktopRefusal) -> Status {
    let (counter, text) = match refusal {
        DesktopRefusal::AgentBusy => (&state.counters.shell_claim_busy, SHELL_CLAIM_BUSY_TEXT),
        DesktopRefusal::GatewayFull => (&state.counters.shell_claim_capped, SHELL_CLAIM_FULL_TEXT),
    };
    bump(counter);
    tracing::warn!(tenant = %identity.tenant, agent = %identity.agent_id, ?refusal, "shell claim slot refused");
    Status::resource_exhausted(text)
}


/// The identity, the request rate once and the claim slot, all before tonic decodes any byte of the body.
pub fn enter_shell_claim(state: &ServerState, shell_claim: &SharedShellClaim, request: &Request<Body>) -> Result<ShellClaimPermit, Status> {
    let identity = request_identity(request)?;
    admit_request(state, &identity, RequestKind::Control)?;
    open_shell_claim_slot(state, shell_claim, &identity)
}


/// Unary failures reach the caller as a response head: this counts the ones refused for size against the message bound.
pub fn count_oversized_shell_claim(state: &SharedState, response: GrpcResponse) -> GrpcResponse {
    if let Some(status) = Status::from_header_map(response.headers()) {
        count_oversized_at(state, &status, MAX_SHELL_CLAIM_MESSAGE_BYTES);
    }
    response
}


pub async fn serve_shell_claim(state: SharedState, shell_claim: SharedShellClaim, admitted: Request<Body>) -> GrpcResponse {
    let handler_state = Arc::clone(&state);
    let response = Grpc::new(ProstCodec::<ShellClaimReply, ShellClaimRequest>::default())
        .max_decoding_message_size(MAX_SHELL_CLAIM_MESSAGE_BYTES)
        .unary(
            service_fn(move |claim| handle_shell_claim(Arc::clone(&handler_state), Arc::clone(&shell_claim), claim)),
            admitted,
        )
        .await;
    count_oversized_shell_claim(&state, response)
}


pub async fn shell_claim_route(state: SharedState, shell_claim: SharedShellClaim, request: Request<Body>) -> Result<GrpcResponse, Infallible> {
    let route_state = Arc::clone(&state);
    guarded(&route_state, request, move |admitted| async move {
        match enter_shell_claim(&state, &shell_claim, &admitted) {
            Ok(_permit) => Ok(serve_shell_claim(Arc::clone(&state), shell_claim, admitted).await),
            Err(status) => Ok(status.into_http()),
        }
    })
    .await
}


/// The claim is an opaque blob: only its size is looked at here, the relay and the platform decide everything else.
pub fn checked_shell_claim(state: &ServerState, claim: Vec<u8>) -> Result<Vec<u8>, Status> {
    if (1..=MAX_SHELL_CLAIM_BYTES).contains(&claim.len()) {
        Ok(claim)
    } else {
        bump(&state.counters.shell_claim_malformed);
        tracing::warn!("shell claim malformed, refused");
        Err(Status::invalid_argument(SHELL_CLAIM_MALFORMED_TEXT))
    }
}


pub fn shell_claim_relay_failure(state: &ServerState, identity: &Identity) -> Status {
    bump(&state.counters.shell_claim_failed);
    tracing::warn!(tenant = %identity.tenant, agent = %identity.agent_id, "shell claim relay failed");
    Status::unavailable(SHELL_CLAIM_UNAVAILABLE_TEXT)
}


pub fn checked_shell_reply(state: &ServerState, identity: &Identity, reply: Vec<u8>) -> Result<Vec<u8>, Status> {
    if reply.len() > MAX_SHELL_REPLY_BYTES {
        bump(&state.counters.shell_claim_reply_oversized);
        tracing::warn!(tenant = %identity.tenant, agent = %identity.agent_id, "shell claim reply above the bound dropped");
        Err(Status::unavailable(SHELL_CLAIM_UNAVAILABLE_TEXT))
    } else {
        Ok(reply)
    }
}


/// The relay call under its own deadline; its error never reaches the status.
pub async fn relay_shell_claim(state: &ServerState, shell_claim: &SharedShellClaim, identity: Identity, claim: Vec<u8>) -> Result<Vec<u8>, Status> {
    let reported = identity.clone();
    let answered = timeout(Duration::from_secs(SHELL_CLAIM_RELAY_SECONDS), (shell_claim.relay)(identity, claim)).await;
    let reply = answered
        .map_err(|_elapsed| shell_claim_relay_failure(state, &reported))?
        .map_err(|_failed| shell_claim_relay_failure(state, &reported))?;
    checked_shell_reply(state, &reported, reply)
}


/// Checks in order: identity, size of the decoded claim, then the relay; the identity is the one the connection attached.
pub async fn handle_shell_claim(
    state: SharedState,
    shell_claim: SharedShellClaim,
    request: tonic::Request<ShellClaimRequest>,
) -> Result<tonic::Response<ShellClaimReply>, Status> {
    let identity = identity_of(&request)?;
    let claim = checked_shell_claim(&state, request.into_inner().claim)?;
    let reply = relay_shell_claim(&state, &shell_claim, identity, claim).await?;
    bump(&state.counters.shell_claim_relayed);
    Ok(tonic::Response::new(ShellClaimReply { reply }))
}
