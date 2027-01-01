//! The signature of a code's row: every service can write the table, only the holder of this service's key file can make a row that `claim` accepts.

use crate::error::EnrolError;
use crate::limits::DIGEST_BYTES;
use crate::types::CodeKey;
use ring::hmac::{sign, verify, Key, Tag, HMAC_SHA256};
use secrecy::{ExposeSecret, SecretSlice};


/// Separates this use of the key file from every other one.
pub const KEY_LABEL: &[u8] = b"ostyr passkey-enrol code v1";


pub const REASON_UNSIGNED: &str = "code_unsigned";


pub const REASON_NOT_OURS: &str = "code_not_ours";


pub const REASON_EXPIRED: &str = "code_expired";


/// What a claim read from the table: nothing of it is trusted before `check_row`.
pub struct ClaimedRow {
    pub user_id: String,
    pub generation: i32,
    pub expires: Option<i64>,
    pub mac: Option<Vec<u8>>,
}


/// The key of the codes, derived from the module's key file; core-api's all-zero placeholder for an absent file is public, so it is refused.
pub fn code_key(store_key: &SecretSlice<u8>) -> Result<CodeKey, EnrolError> {
    let bytes = store_key.expose_secret();
    if bytes.iter().all(|byte| *byte == 0) {
        Err(EnrolError::NoKey)
    } else {
        let derived = sign(&Key::new(HMAC_SHA256, bytes), KEY_LABEL);
        Ok(Key::new(HMAC_SHA256, derived.as_ref()))
    }
}


/// Each field after its length on 8 bytes, so no byte can move from one field to the next.
pub fn signed_text(tenant: &str, user_id: &str, digest: &[u8; DIGEST_BYTES], expires: i64) -> Vec<u8> {
    [tenant.as_bytes(), user_id.as_bytes(), digest.as_slice(), expires.to_be_bytes().as_slice()]
        .iter()
        .flat_map(|field| (field.len() as u64).to_be_bytes().into_iter().chain(field.iter().copied()))
        .collect()
}


pub fn sign_code(key: &CodeKey, (tenant, user_id): (&str, &str), digest: &[u8; DIGEST_BYTES], expires: i64) -> Tag {
    sign(key, &signed_text(tenant, user_id, digest, expires))
}


/// The signature first, then the signed expiry against `now` in seconds; the refusal is a fixed audit reason.
pub fn check_row(key: &CodeKey, tenant: &str, digest: &[u8; DIGEST_BYTES], row: &ClaimedRow, now: i64) -> Result<(), &'static str> {
    match (&row.mac, row.expires) {
        (None, _) => Err(REASON_UNSIGNED),
        (Some(mac), Some(expires)) if verify(key, &signed_text(tenant, &row.user_id, digest, expires), mac).is_ok() => {
            (expires > now).then_some(()).ok_or(REASON_EXPIRED)
        }
        _ => Err(REASON_NOT_OURS),
    }
}
