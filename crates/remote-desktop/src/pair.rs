use crate::claims::{check_peer, check_subject};
use crate::error::PairError;
use crate::model::{ConnType, IssuedPair, RelayClaims, Role, SessionSpan, ISSUE_LIFETIME_SECONDS, PAIR_IDENTIFIER_COUNT, SESSION_ID_LENGTH};
use crate::token::issue_token;
use crate::types::{FillFn, Nonce, SessionId, SignerFn};
use core_pg::scope::tenant_scope;


/// What one half of the pair carries beyond its role: the shared session, its own nonce and the identity claims.
pub struct HalfSpec<'a> {
    pub role: Role,
    pub session_id: SessionId,
    pub nonce: Nonce,
    pub subject: &'a str,
}


/// Grammar first, so a hostile value is refused by name before any random draw or signature; a subject never starts with `-`.
pub fn check_pair_inputs(scope: &str, subject: &str, peer: &str) -> Result<(), PairError> {
    tenant_scope(scope).map_err(|_| PairError::Tenant)?;
    if subject.starts_with('-') {
        Err(PairError::Subject)
    } else {
        check_subject(subject).map_err(|_| PairError::Subject)?;
        check_peer(peer).map_err(|_| PairError::Peer)
    }
}


pub fn pair_claims(key_id: &str, half: &HalfSpec, now: u64, session_until: u64, scope: &str, peer: &str) -> RelayClaims {
    RelayClaims {
        key_id: key_id.to_owned(),
        role: half.role,
        conn_type: ConnType::DefaultConn,
        tenant: scope.to_owned(),
        session_id: half.session_id,
        device_peer_id: peer.to_owned(),
        viewer_subject: half.subject.to_owned(),
        not_before: now,
        expires_at: now.saturating_add(ISSUE_LIFETIME_SECONDS),
        nonce: half.nonce,
        session_until,
    }
}


/// Signs one viewer token and one device token of one session, or nothing: the viewer token is dropped when the device token fails.
pub fn issue_pair(
    signer: &SignerFn,
    key_id: &str,
    fill: FillFn,
    span: SessionSpan,
    scope: &str,
    subject: &str,
    peer: &str,
) -> Result<IssuedPair, PairError> {
    check_pair_inputs(scope, subject, peer)?;
    let mut random = [[0; SESSION_ID_LENGTH]; PAIR_IDENTIFIER_COUNT];
    fill(random.as_flattened_mut())?;
    let [session_id, viewer_nonce, device_nonce] = random;
    let SessionSpan { now, session_seconds } = span;
    let session_until = now.saturating_add(session_seconds);
    if viewer_nonce == device_nonce {
        Err(PairError::SameNonce)
    } else {
        let viewer = pair_claims(
            key_id,
            &HalfSpec {
                role: Role::Viewer,
                session_id,
                nonce: viewer_nonce,
                subject,
            },
            now,
            session_until,
            scope,
            peer,
        );
        let device = pair_claims(
            key_id,
            &HalfSpec {
                role: Role::Device,
                session_id,
                nonce: device_nonce,
                subject: "",
            },
            now,
            session_until,
            scope,
            peer,
        );
        let viewer_token = issue_token(signer, &viewer)?;
        let device_token = issue_token(signer, &device)?;
        Ok(IssuedPair {
            session_id,
            viewer_token,
            device_token,
            expires_at: viewer.expires_at,
        })
    }
}
