//! The two ids `zitadelinit` records for the enrolment machine user, read from its flat `zitadel-login.yaml`.

use crate::error::RecordedError;
use crate::limits::RECORDED_FILE_MAX;
use crate::selfcheck::Recorded;
use core_api::zitadel_login::{is_digits, ID_MAX_DIGITS};
use core_config::parse::read_bytes_capped;
use std::path::Path;


pub const USER_KEY: &str = "enrol_user_id";


pub const PAT_KEY: &str = "enrol_pat_id";


/// The value of the one `key: value` line named `key`; other lines and other keys are ignored.
pub fn value_of<'a>(text: &'a str, key: &str) -> Result<&'a str, RecordedError> {
    let mut found = text
        .lines()
        .filter_map(|line| line.split_once(": "))
        .filter(|(name, _value)| *name == key)
        .map(|(_name, value)| value);
    let first = found.next().ok_or(RecordedError::Keys)?;
    if found.next().is_some() {
        Err(RecordedError::Keys)
    } else if is_digits(first, ID_MAX_DIGITS) {
        Ok(first)
    } else {
        Err(RecordedError::NotDigits)
    }
}


pub const DECOY_KEY: &str = "decoy_user_id";


/// True when a `decoy_user_id: ` line exists, so a missing key is told apart from a repeated or malformed one.
pub fn has_key(text: &str, key: &str) -> bool {
    text.lines().filter_map(|line| line.split_once(": ")).any(|(name, _value)| name == key)
}


/// Printable ASCII and line feeds only, checked before any line is read.
pub fn is_plain_ascii(bytes: &[u8]) -> bool {
    bytes.iter().all(|byte| byte.is_ascii_graphic() || *byte == b' ' || *byte == b'\n')
}


/// The login decoy's id: one capped read, the key present exactly once, digits, and never the enrolment user's own id.
pub fn read_decoy(path: &Path) -> Result<String, RecordedError> {
    let bytes = read_bytes_capped(path, RECORDED_FILE_MAX)?;
    let text = String::from_utf8(bytes).map_err(|_| RecordedError::NotAscii)?;
    is_plain_ascii(text.as_bytes()).then_some(()).ok_or(RecordedError::NotAscii)?;
    has_key(&text, DECOY_KEY).then_some(()).ok_or(RecordedError::NoDecoy)?;
    let decoy = value_of(&text, DECOY_KEY)?;
    let enrol = value_of(&text, USER_KEY)?;
    (decoy != enrol).then(|| decoy.to_owned()).ok_or(RecordedError::DecoyIsEnrol)
}


/// The ids of the enrolment user and of its recorded token: one capped read, then a flat parse of the two keys.
pub fn read_recorded(path: &Path) -> Result<Recorded, RecordedError> {
    let bytes = read_bytes_capped(path, RECORDED_FILE_MAX)?;
    let text = String::from_utf8(bytes).map_err(|_| RecordedError::NotAscii)?;
    is_plain_ascii(text.as_bytes()).then_some(()).ok_or(RecordedError::NotAscii)?;
    Ok(Recorded {
        user_id: value_of(&text, USER_KEY)?.to_owned(),
        pat_id: value_of(&text, PAT_KEY)?.to_owned(),
    })
}
