use crate::error::GatewayError;
use crate::model::{Gateway, Refusals};
use crate::publish::{admit, check_identity};
use crate::session::{session_for, settings_of};
use agent_channel::model::{DesktopState, Identity, RelayError, MAX_DESKTOP_RELAYS_IN_FLIGHT};
use agent_channel::types::{RelayFn, SharedDesktop};
use agent_command::desktop_claim::MAX_DESKTOP_REPLY_BYTES;
use async_nats::client::{RequestError, RequestErrorKind};
use async_nats::Message;
use bytes::Bytes;
use siem_ingest::nats::millis;
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::timeout;


/// The subject prefix of a desktop claim request; the platform answers on it, the gateway never subscribes to it.
pub const DESKTOP_SUBJECT_PREFIX: &str = "desktop.claim";


/// Milliseconds the gateway waits for the platform's reply, under the claim route's 9 s and the agent's 10 s.
pub const DESKTOP_CLAIM_REQUEST_MS: u64 = 8_000;


/// Claims being relayed at once by one gateway; an over-cap claim is refused before any NATS request.
pub const MAX_DESKTOP_CLAIMS_IN_FLIGHT: usize = 64;


/// The subject of one agent's claim, built from the certificate identity only, after the order-subject token grammar.
pub fn claim_subject(identity: &Identity) -> Result<String, GatewayError> {
    check_identity(identity)?;
    Ok(format!("{DESKTOP_SUBJECT_PREFIX}.{}.{}", identity.tenant, identity.agent_id))
}


/// Counts one refusal and gives the fixed error; the reason is the counter, never a NATS text.
pub fn unavailable(counter: &AtomicU64) -> GatewayError {
    counter.fetch_add(1, Ordering::SeqCst);
    GatewayError::DesktopUnavailable
}


/// No responder has its own counter, any other request error is a failure (the 8 s deadline fires before the client's own timeout).
pub fn request_counter<'a>(refusals: &'a Refusals, error: &RequestError) -> &'a AtomicU64 {
    if error.kind() == RequestErrorKind::NoResponders {
        &refusals.desktop_no_responder
    } else {
        &refusals.desktop_failed
    }
}


/// The reply bytes untouched, unless the message is a status or above `MAX_DESKTOP_REPLY_BYTES` (the NATS `max_payload`, 1 MiB by default, is the first bound).
pub fn checked_reply(refusals: &Refusals, message: &Message) -> Result<Vec<u8>, GatewayError> {
    if message.status.is_some() {
        Err(unavailable(&refusals.desktop_failed))
    } else if message.payload.len() > MAX_DESKTOP_REPLY_BYTES {
        Err(unavailable(&refusals.desktop_reply_oversized))
    } else {
        Ok(message.payload.to_vec())
    }
}


/// The session and the one request, with no retry: the platform answers a claim once.
pub async fn send_claim(gateway: &Gateway, subject: String, claim: Vec<u8>) -> Result<Message, GatewayError> {
    let refusals = &gateway.refusals;
    let settings = settings_of(gateway);
    let (client, _jetstream) = session_for(gateway, &settings)
        .await
        .map_err(|_error| unavailable(&refusals.desktop_failed))?;
    client
        .request(subject, Bytes::from(claim))
        .await
        .map_err(|error| unavailable(request_counter(refusals, &error)))
}


/// One claim as one NATS request under `deadline` covering the session and the reply; the claim and the reply are never parsed or logged.
pub async fn relay_claim_within(gateway: &Gateway, identity: &Identity, claim: Vec<u8>, deadline: Duration) -> Result<Vec<u8>, GatewayError> {
    let refusals = &gateway.refusals;
    let subject = claim_subject(identity).map_err(|_error| unavailable(&refusals.desktop_bad_identity))?;
    let _slot = admit(&gateway.desktop_in_flight, gateway.desktop_claim_cap).map_err(|_error| unavailable(&refusals.desktop_over_cap))?;
    let message = timeout(deadline, send_claim(gateway, subject, claim))
        .await
        .map_err(|_elapsed| unavailable(&refusals.desktop_timeout))??;
    let reply = checked_reply(refusals, &message)?;
    refusals.desktop_relayed.fetch_add(1, Ordering::SeqCst);
    Ok(reply)
}


/// One claim under `DESKTOP_CLAIM_REQUEST_MS`.
pub async fn relay_claim(gateway: &Gateway, identity: &Identity, claim: Vec<u8>) -> Result<Vec<u8>, GatewayError> {
    relay_claim_within(gateway, identity, claim, millis(DESKTOP_CLAIM_REQUEST_MS)).await
}


/// The relay function of the claim route: every failure is the fixed `RelayError::Failed`.
pub fn desktop_relay(gateway: Arc<Gateway>) -> RelayFn {
    Box::new(move |identity, claim| {
        let relaying = Arc::clone(&gateway);
        Box::pin(async move { relay_claim(&relaying, &identity, claim).await.map_err(|_error| RelayError::Failed) })
    })
}


/// The claim route's state: the NATS relay and the gateway-wide cap of the channel.
pub fn mounted_desktop(gateway: &Arc<Gateway>) -> SharedDesktop {
    Arc::new(DesktopState {
        relay: desktop_relay(Arc::clone(gateway)),
        running: Mutex::new(HashSet::new()),
        max_concurrent: MAX_DESKTOP_RELAYS_IN_FLIGHT,
    })
}
