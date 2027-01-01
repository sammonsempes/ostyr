use crate::error::EnrolError;
use crate::limits::{AGENT_ID_HEX_CHARS, AGENT_ID_PREFIX, CODE_BYTES, CODE_CHARS, DIGEST_BYTES, SERIAL_BYTES, SERIAL_SIGN_BIT};
use crate::types::FillFn;
use data_encoding::HEXLOWER;
use secrecy::SecretString;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;


/// 16 bytes from the injected source, as 32 lowercase hex characters: never a leading `-`, shell-inert.
pub fn generate_code(fill: FillFn) -> Result<SecretString, EnrolError> {
    let mut bytes = Zeroizing::new([0u8; CODE_BYTES]);
    fill(bytes.as_mut_slice())?;
    Ok(SecretString::from(HEXLOWER.encode(bytes.as_slice())))
}


/// Exactly 32 lowercase hexadecimal characters, checked before any hash or query.
pub fn is_well_formed(code: &str) -> bool {
    is_lower_hex(code, CODE_CHARS)
}


pub fn is_lower_hex(text: &str, length: usize) -> bool {
    text.len() == length && text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}


/// The digest of the code text itself, so no two spellings share a row.
pub fn digest_of(code: &str) -> [u8; DIGEST_BYTES] {
    Sha256::digest(code.as_bytes()).into()
}


/// `android-` and 32 lowercase hex characters.
pub fn check_agent_id(agent_id: &str) -> Result<(), EnrolError> {
    if agent_id
        .strip_prefix(AGENT_ID_PREFIX)
        .is_some_and(|rest| is_lower_hex(rest, AGENT_ID_HEX_CHARS))
    {
        Ok(())
    } else {
        Err(EnrolError::InvalidAgentId)
    }
}


/// 16 bytes whose first byte keeps the DER integer positive and non-zero.
pub fn check_serial(serial: &[u8]) -> Result<(), EnrolError> {
    match serial.first() {
        Some(first) if serial.len() == SERIAL_BYTES && *first != 0 && first & SERIAL_SIGN_BIT == 0 => Ok(()),
        _other => Err(EnrolError::InvalidSerial),
    }
}
