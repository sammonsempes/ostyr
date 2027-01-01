use crate::types::SysmonReadError;


/// One leaf and no parent of ours: a missing parent would be made volatile too, and refuse any lasting subkey.
pub const RESTART_KEY_PREFIX: &str = r"SOFTWARE\OstyrRepair-";


/// The hex digits of a SHA-256, the only part of the path that changes.
pub const RESTART_DIGEST_CHARS: usize = 64;


fn is_digest_char(byte: u8) -> bool {
    byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')
}


/// The path below `HKEY_LOCAL_MACHINE` of the restart key of a digest: exactly 64 lower-case hexadecimal digits, anything else is `BadName`.
pub fn restart_key_path(digest: &str) -> Result<String, SysmonReadError> {
    (digest.len() == RESTART_DIGEST_CHARS && digest.bytes().all(is_digest_char))
        .then(|| format!("{RESTART_KEY_PREFIX}{digest}"))
        .ok_or(SysmonReadError::BadName { what: "restart key digest" })
}
