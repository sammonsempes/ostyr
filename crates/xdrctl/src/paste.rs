use crate::alerts::NONE_MARK;
use crate::error::CliError;
use crate::reports::MAX_SHOWN_CHARS;
use crate::risk::valid_risk_id;
use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};


/// Everything outside `[A-Za-z0-9._-]` is encoded: `~` too (a bare `~root` tilde-expands in a shell).
pub const PASTE_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'.').remove(b'_');


pub const ENCODED_HYPHEN: &str = "%2D";


pub const HEX_DIGITS_PER_ESCAPE: usize = 2;


pub const UNUSABLE_ID: &str = "%%unusable-id";


pub const UNUSABLE_NAME: &str = "%%unusable-name";


pub const UNUSABLE_KEY: &str = "%%unusable-key";


pub const CUT_PASTE_MARK: &str = "%%cut";


/// Characters a free-text value may keep raw: none is active in a shell (the space only splits an unquoted word).
pub const INERT_PUNCTUATION: &str = " ._:/@+,=-";


/// The shell-inert text form of a value: only `[A-Za-z0-9._%-]`, never a leading `-` (it would read as an option).
pub fn paste_form(text: &str) -> String {
    let encoded = utf8_percent_encode(text, PASTE_ENCODE_SET).to_string();
    match encoded.strip_prefix('-') {
        Some(rest) => format!("{ENCODED_HYPHEN}{rest}"),
        None => encoded,
    }
}


/// True when every `%` of the argument is followed by two hex digits: a printed form never holds any other `%`.
pub fn escapes_well_formed(argument: &str) -> bool {
    let bytes = argument.as_bytes();
    bytes.iter().enumerate().filter(|(_, byte)| **byte == b'%').all(|(at, _)| {
        bytes
            .get(at + 1..)
            .is_some_and(|rest| rest.iter().take(HEX_DIGITS_PER_ESCAPE).filter(|digit| digit.is_ascii_hexdigit()).count() == HEX_DIGITS_PER_ESCAPE)
    })
}


/// Decodes a printed form once; a `%` without two hex digits or bytes that are not UTF-8 are the fixed `InvalidArgument`.
pub fn paste_decode(argument: &str, name: &'static str) -> Result<String, CliError> {
    if escapes_well_formed(argument) {
        percent_decode_str(argument)
            .decode_utf8()
            .map(|decoded| decoded.into_owned())
            .map_err(|_| CliError::InvalidArgument(name))
    } else {
        Err(CliError::InvalidArgument(name))
    }
}


pub fn paste_decode_optional(argument: Option<&str>, name: &'static str) -> Result<Option<String>, CliError> {
    argument.map(|text| paste_decode(text, name)).transpose()
}


/// A value the client grammar accepts prints in paste form, anything else prints the fixed `marker`, never the text.
pub fn paste_if(text: &str, valid: fn(&str) -> bool, marker: &str) -> String {
    if valid(text) {
        paste_form(text)
    } else {
        marker.to_owned()
    }
}


/// As `paste_if`, but prints only the first `max_chars` characters: the grammar is checked on the whole value, the cut comes before the encoding.
pub fn paste_prefix(text: &str, valid: fn(&str) -> bool, marker: &str, max_chars: usize) -> String {
    if valid(text) {
        paste_form(&text.chars().take(max_chars).collect::<String>())
    } else {
        marker.to_owned()
    }
}


/// A host, user or device name another command takes back as a risk entity id.
pub fn paste_name(name: Option<&str>) -> String {
    name.map_or_else(|| NONE_MARK.to_owned(), |text| paste_if(text, valid_risk_id, UNUSABLE_NAME))
}


/// Free text another command might be fed (an attribute value, a sighting reference): readable when inert, else percent-encoded and cut at `%%cut`.
pub fn inert_text(text: &str) -> String {
    let kept: String = text.chars().take(MAX_SHOWN_CHARS).collect();
    let cut = text.chars().nth(MAX_SHOWN_CHARS).is_some();
    let plain = !cut
        && !kept.starts_with('-')
        && kept
            .chars()
            .all(|found| found.is_ascii_alphanumeric() || INERT_PUNCTUATION.contains(found));
    if plain {
        kept
    } else {
        format!("{}{}", paste_form(&kept), if cut { CUT_PASTE_MARK } else { "" })
    }
}
