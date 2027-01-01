use crate::error::EnrolError;
use crate::limits::{CODE_BYTES, CODE_CHARS, DIGEST_BYTES};
use crate::types::FillFn;
use data_encoding::BASE64URL_NOPAD;
use secrecy::SecretString;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;


/// 32 bytes from the injected source, as 43 characters of base64url without padding.
pub fn generate_code(fill: FillFn) -> Result<SecretString, EnrolError> {
    let mut bytes = Zeroizing::new([0u8; CODE_BYTES]);
    fill(bytes.as_mut_slice())?;
    Ok(SecretString::from(BASE64URL_NOPAD.encode(bytes.as_slice())))
}


/// Exactly 43 characters of `[A-Za-z0-9_-]`, checked before any hash or query.
pub fn is_well_formed(code: &str) -> bool {
    code.len() == CODE_CHARS && code.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}


/// The digest of the code text itself, so no two spellings share a row.
pub fn digest_of(code: &str) -> [u8; DIGEST_BYTES] {
    Sha256::digest(code.as_bytes()).into()
}
