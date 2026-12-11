use crate::client::status_error;
use crate::error::ChannelError;
use crate::model::{
    DesktopGranted, DESKTOP_CLIENT_REFUSED_TEXT, DESKTOP_PASSWORD_LENGTH, DESKTOP_PATH, DESKTOP_REPLY_SECONDS, MAX_DESKTOP_GRANT_BYTES,
    MAX_DESKTOP_TOKEN_BYTES,
};
use crate::proto::{DesktopClaim, DesktopConsent, DesktopGrant};
use agent_command::action::valid_desktop_session_id;
use http::uri::PathAndQuery;
use secrecy::SecretString;
use std::time::Duration;
use tokio::time::timeout;
use tonic::client::Grpc;
use tonic::transport::Channel;
use tonic::Status;
use tonic_prost::ProstCodec;


/// A base64url token without padding, 1 to `MAX_DESKTOP_TOKEN_BYTES` bytes.
pub fn valid_token(token: &str) -> bool {
    (1..=MAX_DESKTOP_TOKEN_BYTES).contains(&token.len()) && token.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}


/// Exactly `DESKTOP_PASSWORD_LENGTH` lowercase hexadecimal characters.
pub fn valid_password(password: &str) -> bool {
    password.len() == DESKTOP_PASSWORD_LENGTH && password.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}


/// The refusal of a claim: the code of the server status and a fixed text, never the server's message.
pub fn refusal(status: Status) -> ChannelError {
    status_error(Status::new(status.code(), DESKTOP_CLIENT_REFUSED_TEXT))
}


/// The grant is returned only when both values pass their grammar; they are held as secrets from here on.
pub fn granted_of(grant: DesktopGrant) -> Result<DesktopGranted, ChannelError> {
    if valid_token(&grant.device_token) && valid_password(&grant.password) {
        Ok(DesktopGranted {
            device_token: SecretString::from(grant.device_token),
            password: SecretString::from(grant.password),
        })
    } else {
        tracing::warn!("desktop grant from the server malformed, refused");
        Err(ChannelError::DesktopGrant)
    }
}


/// One unary call read under `MAX_DESKTOP_GRANT_BYTES`.
pub async fn call_claim(channel: Channel, claim: DesktopClaim) -> Result<DesktopGrant, ChannelError> {
    let mut grpc = Grpc::new(channel).max_decoding_message_size(MAX_DESKTOP_GRANT_BYTES);
    grpc.ready().await?;
    grpc.unary(
        tonic::Request::new(claim),
        PathAndQuery::from_static(DESKTOP_PATH),
        ProstCodec::<DesktopClaim, DesktopGrant>::default(),
    )
    .await
    .map(tonic::Response::into_inner)
    .map_err(refusal)
}


/// Claims the credentials of one session after the user's consent; the whole call ends within `DESKTOP_REPLY_SECONDS`.
pub async fn claim_desktop(channel: Channel, session_id: &str, consent: DesktopConsent) -> Result<DesktopGranted, ChannelError> {
    valid_desktop_session_id(session_id).then_some(()).ok_or(ChannelError::DesktopSessionId)?;
    let claim = DesktopClaim {
        session_id: session_id.to_owned(),
        consent: i32::from(consent),
    };
    let reply = timeout(Duration::from_secs(DESKTOP_REPLY_SECONDS), call_claim(channel, claim))
        .await
        .map_err(|_elapsed| {
            tracing::warn!(seconds = DESKTOP_REPLY_SECONDS, "desktop claim not answered before the deadline");
            ChannelError::CallTimedOut {
                seconds: DESKTOP_REPLY_SECONDS,
            }
        })??;
    granted_of(reply)
}
