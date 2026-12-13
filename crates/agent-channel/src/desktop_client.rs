use crate::client::status_error;
use crate::error::ChannelError;
use crate::identity::identity_from_certificate;
use crate::model::{
    DesktopClaimInput, DesktopGranted, DesktopOrder, CLAIM_SIGNATURE_SCHEME, DESKTOP_CLIENT_REFUSED_TEXT, DESKTOP_PATH, DESKTOP_REPLY_SECONDS,
    MAX_DESKTOP_REPLY_MESSAGE_BYTES,
};
use crate::proto::{DesktopClaim, DesktopReply};
use agent_command::action::valid_desktop_session_id;
use agent_command::desktop_claim::{
    check_reply, claim_bytes, new_claim_keypair, open_grant, push_field, ClaimFields, Consent, Grant, ParsedClaim, ReplyExpectation,
    MAX_CLAIM_CERT_BYTES, MAX_CLAIM_SIGNATURE_BYTES,
};
use agent_command::types::ClaimSecret;
use http::uri::PathAndQuery;
use rustls::sign::Signer;
use rustls_pki_types::CertificateDer;
use secrecy::SecretString;
use std::fmt::Display;
use std::time::Duration;
use tokio::time::timeout;
use tonic::client::Grpc;
use tonic::transport::Channel;
use tonic::{Code, Status};
use tonic_prost::ProstCodec;


/// Logs the kind of failure (every error here has a fixed text) and returns the one error the caller sees.
pub fn claim_failure(reason: &dyn Display) -> ChannelError {
    tracing::warn!(%reason, "desktop claim cannot be built");
    ChannelError::DesktopClaim
}


/// The reply is refused with one fixed error; the reason names a variant, never a peer byte.
pub fn reply_failure(reason: &dyn Display) -> ChannelError {
    tracing::warn!(%reason, "desktop reply refused");
    ChannelError::DesktopReply
}


/// The refusal of a claim: the code of the server status and a fixed text, never the server's message, details or metadata.
pub fn refusal(status: &Status) -> ChannelError {
    status_error(Status::new(status.code(), DESKTOP_CLIENT_REFUSED_TEXT))
}


/// The channel is not ready: the cause may hold peer bytes, so only a fixed `Unavailable` is kept.
pub fn unready_failure(_error: tonic::transport::Error) -> ChannelError {
    tracing::warn!("desktop channel not ready");
    refusal(&Status::new(Code::Unavailable, DESKTOP_CLIENT_REFUSED_TEXT))
}


/// The production signing step: the chosen signer over the claim bytes.
pub fn sign_message(signer: &dyn Signer, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
    signer.sign(message)
}


/// The first certificate of the chain the channel presents and the signer of its key, chosen among `CLAIM_SIGNATURE_SCHEME` only.
pub fn claim_signer(config: &rustls::ClientConfig) -> Result<(CertificateDer<'static>, Box<dyn Signer>), ChannelError> {
    let certified = config
        .client_auth_cert_resolver
        .resolve(&[], &[CLAIM_SIGNATURE_SCHEME])
        .ok_or_else(|| claim_failure(&"no client certificate"))?;
    let leaf = certified
        .cert
        .first()
        .filter(|certificate| certificate.len() <= MAX_CLAIM_CERT_BYTES)
        .ok_or_else(|| claim_failure(&"no leaf certificate within the bound"))?;
    let signer = certified
        .key
        .choose_scheme(&[CLAIM_SIGNATURE_SCHEME])
        .ok_or_else(|| claim_failure(&"the key does not sign with ECDSA P-256"))?;
    Ok((leaf.clone(), signer))
}


/// The claim for the order: fresh key, the agent's own identity from its leaf, signed with the key of the TLS config; returns the secret, the parsed claim and its frame.
pub fn build_claim(input: &DesktopClaimInput, order: &DesktopOrder, consent: Consent) -> Result<(ClaimSecret, ParsedClaim, Vec<u8>), ChannelError> {
    valid_desktop_session_id(order.session_id)
        .then_some(())
        .ok_or_else(|| claim_failure(&"malformed session id"))?;
    let (leaf, signer) = claim_signer(input.config)?;
    let identity = identity_from_certificate(&leaf).map_err(|error| claim_failure(&error))?;
    let (secret, public) = new_claim_keypair(input.fill).map_err(|error| claim_failure(&error))?;
    let fields = ClaimFields {
        claim_key: public,
        tenant: identity.tenant,
        agent: identity.agent_id,
        session_id: order.session_id.to_owned(),
        consent,
        issued_at: (input.clock)(),
        certificate: leaf.to_vec(),
    };
    let signed = claim_bytes(&fields).map_err(|error| claim_failure(&error))?;
    let signature = (input.sign)(signer.as_ref(), &signed).map_err(|error| claim_failure(&error))?;
    let mut frame = signed.clone();
    push_field(&mut frame, &signature, 1, MAX_CLAIM_SIGNATURE_BYTES).map_err(|error| claim_failure(&error))?;
    let parsed = ParsedClaim { fields, signed, signature };
    Ok((secret, parsed, frame))
}


/// One unary call read under `MAX_DESKTOP_REPLY_MESSAGE_BYTES`, never the settings' message bound.
pub async fn call_claim(channel: Channel, claim: Vec<u8>) -> Result<Vec<u8>, ChannelError> {
    let mut grpc = Grpc::new(channel).max_decoding_message_size(MAX_DESKTOP_REPLY_MESSAGE_BYTES);
    grpc.ready().await.map_err(unready_failure)?;
    grpc.unary(
        tonic::Request::new(DesktopClaim { claim }),
        PathAndQuery::from_static(DESKTOP_PATH),
        ProstCodec::<DesktopClaim, DesktopReply>::default(),
    )
    .await
    .map(|response| response.into_inner().reply)
    .map_err(|status| refusal(&status))
}


/// Both the session of the expectation and the one inside the claim come from the same order.
pub fn expectation_of<'claim>(order: &DesktopOrder<'claim>, claim: &'claim ParsedClaim) -> ReplyExpectation<'claim> {
    ReplyExpectation {
        key_id: order.key_id,
        session_id: order.session_id,
        claim,
    }
}


/// The grant is returned only when both values passed their grammar inside `open_grant`; they are held as secrets from here on.
pub fn granted_of(grant: &Grant) -> DesktopGranted {
    DesktopGranted {
        device_token: SecretString::from(grant.device_token.as_str().to_owned()),
        password: SecretString::from(grant.password.as_str().to_owned()),
    }
}


/// Accepts the reply only after its signature, claim digest, session and window checked, and the sealed grant opened with this call's key.
pub fn open_reply(
    input: &DesktopClaimInput,
    order: &DesktopOrder,
    secret: &ClaimSecret,
    claim: &ParsedClaim,
    reply: &[u8],
) -> Result<DesktopGranted, ChannelError> {
    let sealed = check_reply(input.keys, reply, &expectation_of(order, claim), (input.clock)()).map_err(|error| reply_failure(&error))?;
    let grant = open_grant(secret, claim, &sealed).map_err(|error| reply_failure(&error))?;
    Ok(granted_of(&grant))
}


/// Claims the credentials of one session; the whole call ends within `DESKTOP_REPLY_SECONDS` and the claim key dies with this call.
pub async fn claim_desktop(
    channel: Channel,
    input: &DesktopClaimInput<'_>,
    order: &DesktopOrder<'_>,
    consent: Consent,
) -> Result<DesktopGranted, ChannelError> {
    let (secret, claim, frame) = build_claim(input, order, consent)?;
    let reply = timeout(Duration::from_secs(DESKTOP_REPLY_SECONDS), call_claim(channel, frame))
        .await
        .map_err(|_elapsed| {
            tracing::warn!(seconds = DESKTOP_REPLY_SECONDS, "desktop claim not answered before the deadline");
            ChannelError::CallTimedOut {
                seconds: DESKTOP_REPLY_SECONDS,
            }
        })??;
    open_reply(input, order, &secret, &claim, &reply)
}
