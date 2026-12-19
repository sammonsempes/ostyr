use crate::client::status_error;
use crate::desktop_client::claim_signer;
use crate::error::ChannelError;
use crate::identity::identity_from_certificate;
use crate::model::{
    ShellClaimInput, ShellOrder, MAX_SHELL_REPLY_MESSAGE_BYTES, SHELL_CLAIM_CLIENT_REFUSED_TEXT, SHELL_CLAIM_PATH, SHELL_CLAIM_SECONDS,
};
use crate::proto::{ShellClaimReply, ShellClaimRequest};
use agent_command::action::valid_session_id;
use agent_command::desktop_claim::{new_claim_keypair, push_field, MAX_CLAIM_SIGNATURE_BYTES};
use agent_command::shell_claim::{
    check_shell_reply, open_secret, shell_claim_bytes, ParsedShellClaim, ShellClaimFields, ShellReplyExpectation, ShellSecret,
};
use agent_command::types::ClaimSecret;
use http::uri::PathAndQuery;
use std::fmt::Display;
use std::time::Duration;
use tokio::time::timeout;
use tonic::client::Grpc;
use tonic::transport::Channel;
use tonic::{Code, Status};
use tonic_prost::ProstCodec;


/// Logs the kind of failure (every error here has a fixed text) and returns the one error the caller sees.
pub fn shell_claim_failure(reason: &dyn Display) -> ChannelError {
    tracing::warn!(%reason, "shell claim cannot be built");
    ChannelError::ShellClaim
}


/// The reply is refused with one fixed error; the reason names a variant, never a peer byte.
pub fn shell_reply_failure(reason: &dyn Display) -> ChannelError {
    tracing::warn!(%reason, "shell reply refused");
    ChannelError::ShellReply
}


/// The refusal of a claim: the code of the server status and a fixed text, never the server's message, details or metadata.
pub fn shell_refusal(status: &Status) -> ChannelError {
    status_error(Status::new(status.code(), SHELL_CLAIM_CLIENT_REFUSED_TEXT))
}


/// The channel is not ready: the cause may hold peer bytes, so only a fixed `Unavailable` is kept.
pub fn shell_unready_failure(_error: tonic::transport::Error) -> ChannelError {
    tracing::warn!("shell claim channel not ready");
    shell_refusal(&Status::new(Code::Unavailable, SHELL_CLAIM_CLIENT_REFUSED_TEXT))
}


/// The claim for the order: fresh key, the agent's own identity from its leaf, signed with the key of the TLS config; returns the secret key, the parsed claim and its frame.
pub fn build_shell_claim(input: &ShellClaimInput, order: &ShellOrder) -> Result<(ClaimSecret, ParsedShellClaim, Vec<u8>), ChannelError> {
    valid_session_id(order.session_id)
        .then_some(())
        .ok_or_else(|| shell_claim_failure(&"malformed session id"))?;
    let (leaf, signer) = claim_signer(input.config).map_err(|error| shell_claim_failure(&error))?;
    let identity = identity_from_certificate(&leaf).map_err(|error| shell_claim_failure(&error))?;
    let (secret, public) = new_claim_keypair(input.fill).map_err(|error| shell_claim_failure(&error))?;
    let fields = ShellClaimFields {
        claim_key: public,
        tenant: identity.tenant,
        agent: identity.agent_id,
        session_id: order.session_id.to_owned(),
        issued_at: (input.clock)(),
        certificate: leaf.to_vec(),
    };
    let signed = shell_claim_bytes(&fields).map_err(|error| shell_claim_failure(&error))?;
    let signature = (input.sign)(signer.as_ref(), &signed).map_err(|error| shell_claim_failure(&error))?;
    let mut frame = signed.clone();
    push_field(&mut frame, &signature, 1, MAX_CLAIM_SIGNATURE_BYTES).map_err(|error| shell_claim_failure(&error))?;
    let parsed = ParsedShellClaim { fields, signed, signature };
    Ok((secret, parsed, frame))
}


/// One unary call read under `MAX_SHELL_REPLY_MESSAGE_BYTES`, never the settings' message bound.
pub async fn call_shell_claim(channel: Channel, claim: Vec<u8>) -> Result<Vec<u8>, ChannelError> {
    let mut grpc = Grpc::new(channel).max_decoding_message_size(MAX_SHELL_REPLY_MESSAGE_BYTES);
    grpc.ready().await.map_err(shell_unready_failure)?;
    grpc.unary(
        tonic::Request::new(ShellClaimRequest { claim }),
        PathAndQuery::from_static(SHELL_CLAIM_PATH),
        ProstCodec::<ShellClaimRequest, ShellClaimReply>::default(),
    )
    .await
    .map(|response| response.into_inner().reply)
    .map_err(|status| shell_refusal(&status))
}


/// Both the session of the expectation and the one inside the claim come from the same order.
pub fn shell_expectation_of<'claim>(order: &ShellOrder<'claim>, claim: &'claim ParsedShellClaim) -> ShellReplyExpectation<'claim> {
    ShellReplyExpectation {
        key_id: order.key_id,
        session_id: order.session_id,
        claim,
    }
}


/// Accepts the reply only after its signature, claim digest, session and window checked; the claim key is consumed here and wiped on return.
pub fn open_shell_reply(
    input: &ShellClaimInput,
    order: &ShellOrder,
    secret: ClaimSecret,
    claim: &ParsedShellClaim,
    reply: &[u8],
) -> Result<ShellSecret, ChannelError> {
    let sealed =
        check_shell_reply(input.keys, reply, &shell_expectation_of(order, claim), (input.clock)()).map_err(|error| shell_reply_failure(&error))?;
    open_secret(&secret, claim, &sealed).map_err(|error| shell_reply_failure(&error))
}


/// Claims the secret of one shell session; the whole call ends within `SHELL_CLAIM_SECONDS` and the claim key dies with this call.
pub async fn claim_shell(channel: Channel, input: &ShellClaimInput<'_>, order: &ShellOrder<'_>) -> Result<ShellSecret, ChannelError> {
    let (secret, claim, frame) = build_shell_claim(input, order)?;
    let reply = timeout(Duration::from_secs(SHELL_CLAIM_SECONDS), call_shell_claim(channel, frame))
        .await
        .map_err(|_elapsed| {
            tracing::warn!(seconds = SHELL_CLAIM_SECONDS, "shell claim not answered before the deadline");
            ChannelError::CallTimedOut {
                seconds: SHELL_CLAIM_SECONDS,
            }
        })??;
    open_shell_reply(input, order, secret, &claim, &reply)
}
