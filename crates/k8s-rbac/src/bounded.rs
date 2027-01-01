use crate::error::RbacError;
use crate::limits::{MAX_ENTRIES, MAX_SHOWN};
use serde::de::IgnoredAny;
use serde_json::value::RawValue;


pub fn malformed(error: serde_json::Error) -> RbacError {
    RbacError::Malformed { category: error.classify() }
}


/// Printable ASCII only and at most `MAX_SHOWN` characters, with a marker when cut: an API text never reaches an error raw.
pub fn shown(text: &str) -> String {
    let kept = text
        .chars()
        .take(MAX_SHOWN)
        .map(|character| if character.is_ascii_graphic() { character } else { '?' })
        .collect::<String>();
    if text.chars().count() > MAX_SHOWN {
        format!("{kept}...")
    } else {
        kept
    }
}


/// A JSON array counted without allocating (`IgnoredAny` is zero-sized): refused above `max` before any element is built.
pub fn count_of(raw: Option<&RawValue>, what: &'static str, max: usize) -> Result<usize, RbacError> {
    let count = match raw {
        Some(text) => serde_json::from_str::<Vec<IgnoredAny>>(text.get()).map_err(malformed)?.len(),
        None => 0,
    };
    if count > max {
        Err(RbacError::TooMany { what, max })
    } else {
        Ok(count)
    }
}


pub fn strings_of(raw: Option<&RawValue>, what: &'static str) -> Result<Vec<String>, RbacError> {
    count_of(raw, what, MAX_ENTRIES)?;
    raw.map_or_else(
        || Ok(Vec::new()),
        |text| serde_json::from_str::<Vec<String>>(text.get()).map_err(malformed),
    )
}
