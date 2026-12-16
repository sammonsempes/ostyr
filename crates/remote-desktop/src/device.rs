use crate::claims::{check_key_id, is_custom_peer};
use crate::error::{IssueError, PairError};
use crate::model::{ConnType, DeviceTarget, IssuedDevice, RelayClaims, Role, ISSUE_LIFETIME_SECONDS, NONCE_LENGTH};
use crate::token::issue_token;
use crate::types::{FillFn, KeyWindow, SignerFn};
use core_pg::scope::tenant_scope;
use data_encoding::HEXLOWER;
use zeroize::Zeroizing;


/// The nonce and the password bytes come from one draw of this many parts of `NONCE_LENGTH` bytes.
pub const DEVICE_DRAW_PARTS: usize = 2;


/// Grammar first, so a hostile value is refused before any random draw or signature.
pub fn check_device_inputs(scope: &str, peer: &str, key_id: &str) -> Result<(), PairError> {
    tenant_scope(scope).map_err(|_| PairError::Tenant)?;
    if !is_custom_peer(peer) {
        Err(PairError::Peer)?;
    }
    check_key_id(key_id).map_err(|error| PairError::Issue(IssueError::Claims(error)))
}


/// The window covers the whole token lifetime, else the token would outlive its key.
pub fn check_window(window: KeyWindow, now: u64) -> Result<(), PairError> {
    let (not_before, not_after) = window;
    if not_before <= now && now.saturating_add(ISSUE_LIFETIME_SECONDS) <= not_after {
        Ok(())
    } else {
        Err(PairError::KeyNotCovering)
    }
}


/// Signs one device token of an existing session and draws its password, in one `fill`, or nothing.
pub fn issue_device_token(
    signer: &SignerFn,
    key_id: &str,
    window: KeyWindow,
    fill: FillFn,
    now: u64,
    target: &DeviceTarget,
) -> Result<IssuedDevice, PairError> {
    let DeviceTarget {
        scope,
        session_id,
        peer,
        session_until,
    } = *target;
    check_device_inputs(scope, peer, key_id)?;
    check_window(window, now)?;
    let mut random = Zeroizing::new([[0; NONCE_LENGTH]; DEVICE_DRAW_PARTS]);
    fill(random.as_flattened_mut())?;
    let [nonce, password_bytes] = &*random;
    let mut password = Zeroizing::new(vec![0; HEXLOWER.encode_len(NONCE_LENGTH)]);
    HEXLOWER.encode_mut(password_bytes, &mut password);
    let claims = RelayClaims {
        key_id: key_id.to_owned(),
        role: Role::Device,
        conn_type: ConnType::DefaultConn,
        tenant: scope.to_owned(),
        session_id,
        device_peer_id: peer.to_owned(),
        viewer_subject: String::new(),
        not_before: now,
        expires_at: now.saturating_add(ISSUE_LIFETIME_SECONDS),
        nonce: *nonce,
        session_until,
    };
    let device_token = issue_token(signer, &claims)?;
    Ok(IssuedDevice {
        device_token,
        password,
        expires_at: claims.expires_at,
    })
}
