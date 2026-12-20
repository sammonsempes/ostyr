//! The `rd` of a login: one query key, at most 2 400 bytes, and an https URL of a host the rights file names.

use crate::limits::{MAX_RD_BYTES, MAX_RD_QUERY_BYTES};
use crate::types::Rights;
use crate::verify::encoded_separator;
use url::{form_urlencoded, Host, Url};


pub const RD_KEY: &str = "rd";


pub const HTTPS: &str = "https";


pub const WORD_RD_QUERY: &str = "bad_query";


pub const WORD_RD_BAD: &str = "bad_rd";


/// The one decoded `rd` of a raw query, if any; any other key, a repeated `rd` or an oversized query is refused.
pub fn rd_from_query(query: Option<&str>) -> Result<Option<String>, &'static str> {
    let raw = query.unwrap_or("");
    if raw.len() > MAX_RD_QUERY_BYTES {
        Err(WORD_RD_QUERY)
    } else {
        let pairs: Vec<(String, String)> = form_urlencoded::parse(raw.as_bytes())
            .map(|(key, value)| (key.into_owned(), value.into_owned()))
            .collect();
        if pairs.iter().any(|(key, _)| key != RD_KEY) || pairs.len() > 1 {
            Err(WORD_RD_QUERY)
        } else {
            Ok(pairs.into_iter().next().map(|(_, value)| value))
        }
    }
}


/// A byte the parser would reinterpret: a backslash, a control byte, a space or anything outside ASCII.
pub fn is_unsafe_byte(byte: u8) -> bool {
    byte == b'\\' || byte == b' ' || !byte.is_ascii() || byte.is_ascii_control()
}


/// The parsed URL when its host is a rights host over plain https; the caller keeps `Url::as_str()` only.
pub fn judge_rd(url: Url, rights: &Rights) -> Result<Url, &'static str> {
    let named = match url.host() {
        Some(Host::Domain(domain)) => rights.hosts.contains_key(domain),
        _ => false,
    };
    let plain = url.scheme() == HTTPS && url.username().is_empty() && url.password().is_none() && url.port().is_none() && url.fragment().is_none();
    if named && plain && !url.path().starts_with("//") && !encoded_separator(url.path()) {
        Ok(url)
    } else {
        Err(WORD_RD_BAD)
    }
}


/// `rd` through the checks: size first, then bytes, then one parse, then the host against the rights snapshot.
pub fn check_rd(raw: &str, rights: &Rights) -> Result<Url, &'static str> {
    if raw.len() > MAX_RD_BYTES || raw.bytes().any(is_unsafe_byte) {
        Err(WORD_RD_BAD)
    } else {
        Url::parse(raw).map_err(|_| WORD_RD_BAD).and_then(|url| judge_rd(url, rights))
    }
}
