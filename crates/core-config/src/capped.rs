//! The one bounded reader: at most `max` bytes, one more is refused, and a refusal never holds the bytes read.

use std::io::{self, Read};
use thiserror::Error;


/// `TooLarge` keeps no text; `Io` keeps the read error as its source.
#[derive(Debug, Error)]
pub enum CapError {
    #[error("too_large")]
    TooLarge,
    #[error("io: {0}")]
    Io(#[source] io::Error),
}


/// At most `max` bytes; one byte more is `TooLarge`, and `max + 1` saturates instead of overflowing.
pub fn read_capped_bytes(reader: &mut dyn Read, max: u64) -> Result<Vec<u8>, CapError> {
    let mut bytes = Vec::new();
    Read::take(reader, max.saturating_add(1)).read_to_end(&mut bytes).map_err(CapError::Io)?;
    if bytes.len() as u64 > max {
        Err(CapError::TooLarge)
    } else {
        Ok(bytes)
    }
}
