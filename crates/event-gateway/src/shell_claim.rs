use crate::error::GatewayError;
use crate::model::{Gateway, Refusals};
use crate::publish::{admit, check_identity};
use crate::session::{session_for, settings_of};
use agent_channel::model::{Identity, RelayError, ShellClaimState};
use agent_channel::shell_gate::gate_has_pending;
use agent_channel::types::{RelayFn, SharedShellClaim};
use agent_command::shell_claim::MAX_SHELL_REPLY_BYTES;
use async_nats::client::{RequestError, RequestErrorKind};
use async_nats::Message;
use bytes::Bytes;
use siem_ingest::nats::millis;
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::timeout;


/// The subject prefix of a shell claim request; the platform answers on it, the gateway never subscribes to it.
pub const SHELL_CLAIM_SUBJECT_PREFIX: &str = "shell.claim";


/// Milliseconds the gateway waits for the platform's reply: above the NATS client's own request timeout (5 000 by default), under the claim route's 9 s and the agent's 10 s.
pub const SHELL_CLAIM_REQUEST_MS: u64 = 8_000;


/// Shell claims being relayed at once by one gateway; an over-cap claim is refused before any NATS request.
pub const MAX_SHELL_CLAIMS_RELAYED_IN_FLIGHT: usize = 16;


/// The subject of one agent's claim, built from the certificate identity only, after the order-subject token grammar.
pub fn shell_claim_subject(identity: &Identity) -> Result<String, GatewayError> {
    check_identity(identity)?;
    Ok(format!("{SHELL_CLAIM_SUBJECT_PREFIX}.{}.{}", identity.tenant, identity.agent_id))
}


/// Counts one refusal and gives the fixed error; the reason is the counter, never a NATS text.
pub fn unavailable(counter: &AtomicU64) -> GatewayError {
    counter.fetch_add(1, Ordering::SeqCst);
    GatewayError::ShellClaimUnavailable
}


/// No responder has its own counter, any other request error is a failure.
pub fn request_counter<'a>(refusals: &'a Refusals, error: &RequestError) -> &'a AtomicU64 {
    if error.kind() == RequestErrorKind::NoResponders {
        &refusals.shell_claim_no_responder
    } else {
        &refusals.shell_claim_failed
    }
}


/// The reply bytes untouched, unless the message is a status or above `MAX_SHELL_REPLY_BYTES`.
pub fn checked_reply(refusals: &Refusals, message: &Message) -> Result<Vec<u8>, GatewayError> {
    if message.status.is_some() {
        Err(unavailable(&refusals.shell_claim_failed))
    } else if message.payload.len() > MAX_SHELL_REPLY_BYTES {
        Err(unavailable(&refusals.shell_claim_reply_oversized))
    } else {
        Ok(message.payload.to_vec())
    }
}


/// Fail closed: a claim is relayed only for an identity holding a live gate entry, so a relayed `OpenShell` order is the precondition.
pub fn check_gate(gateway: &Gateway, identity: &Identity) -> Result<(), GatewayError> {
    if gate_has_pending(&gateway.shell_gate, identity) {
        Ok(())
    } else {
        Err(unavailable(&gateway.refusals.shell_claim_no_gate))
    }
}


/// The session and the one request, with no retry.
pub async fn send_claim(gateway: &Gateway, subject: String, claim: Vec<u8>) -> Result<Message, GatewayError> {
    let refusals = &gateway.refusals;
    let settings = settings_of(gateway);
    let (client, _jetstream) = session_for(gateway, &settings)
        .await
        .map_err(|_error| unavailable(&refusals.shell_claim_failed))?;
    client
        .request(subject, Bytes::from(claim))
        .await
        .map_err(|error| unavailable(request_counter(refusals, &error)))
}


/// One claim as one NATS request under `deadline` covering the session and the reply; the claim and the reply are never parsed or logged.
pub async fn relay_shell_claim_within(gateway: &Gateway, identity: &Identity, claim: Vec<u8>, deadline: Duration) -> Result<Vec<u8>, GatewayError> {
    let refusals = &gateway.refusals;
    let subject = shell_claim_subject(identity).map_err(|_error| unavailable(&refusals.shell_claim_bad_identity))?;
    check_gate(gateway, identity)?;
    let _slot = admit(&gateway.shell_claim_in_flight, gateway.shell_claim_cap).map_err(|_error| unavailable(&refusals.shell_claim_over_cap))?;
    let message = timeout(deadline, send_claim(gateway, subject, claim))
        .await
        .map_err(|_elapsed| unavailable(&refusals.shell_claim_timeout))??;
    let reply = checked_reply(refusals, &message)?;
    refusals.shell_claim_relayed.fetch_add(1, Ordering::SeqCst);
    Ok(reply)
}


/// One claim under `SHELL_CLAIM_REQUEST_MS`.
pub async fn relay_shell_claim(gateway: &Gateway, identity: &Identity, claim: Vec<u8>) -> Result<Vec<u8>, GatewayError> {
    relay_shell_claim_within(gateway, identity, claim, millis(SHELL_CLAIM_REQUEST_MS)).await
}


/// The relay function of the claim route: every failure is the fixed `RelayError::Failed`.
pub fn shell_relay(gateway: Arc<Gateway>) -> RelayFn {
    Box::new(move |identity, claim| {
        let relaying = Arc::clone(&gateway);
        Box::pin(async move { relay_shell_claim(&relaying, &identity, claim).await.map_err(|_error| RelayError::Failed) })
    })
}


/// The claim route's state: the NATS relay and the gateway-wide cap of the channel.
pub fn mounted_shell_claim(gateway: &Arc<Gateway>) -> SharedShellClaim {
    Arc::new(ShellClaimState {
        relay: shell_relay(Arc::clone(gateway)),
        running: Mutex::new(HashSet::new()),
        max_concurrent: MAX_SHELL_CLAIMS_RELAYED_IN_FLIGHT,
    })
}
