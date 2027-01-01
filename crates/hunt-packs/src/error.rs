use crate::packs::{MAX_ENTRIES, MAX_FILE_BYTES, MAX_PACKS};
use crate::store::{StateError, MAX_FINDINGS_PAGE};
use core_config::error::ConfigError;
use sha2::{Digest, Sha256};
use std::path::Path;
use thiserror::Error;


pub const MAX_SHOWN_ID: usize = 64;


pub const DIGEST_CHARS: usize = 12;


pub const DIGEST_MARK: char = '#';


pub const MAX_SHOWN_TEXT_CHARS: usize = 240;


pub const MAX_SHOWN_PATH_CHARS: usize = 100;


pub const CUT_MARK: &str = "...";


#[derive(Debug, Error)]
pub enum PackError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("{file}: larger than {} bytes", MAX_FILE_BYTES)]
    FileTooLarge { file: String },
    #[error("{file}: {count} packs, at most {} allowed", MAX_PACKS)]
    TooManyPacks { file: String, count: usize },
    #[error("{file}: pack `{}`: invalid `{field}`", shown_id(.pack))]
    Invalid { file: String, pack: String, field: &'static str },
    #[error("{file}: duplicate pack id `{}`", shown_id(.pack))]
    DuplicateId { file: String, pack: String },
    #[error("pack id `{}` is in both {first} and {second}", shown_id(.pack))]
    DuplicateAcrossFiles { pack: String, first: String, second: String },
    #[error("{dir}: more than {} entries", MAX_ENTRIES)]
    TooManyEntries { dir: String },
    #[error("{file}: a symbolic link is refused")]
    Symlink { file: String },
    #[error("{file}: not a regular file")]
    NotRegular { file: String },
    #[error("cannot read the directory")]
    Scan(#[from] std::io::Error),
}


/// The id itself when it is short and plain, else `#` and the first `DIGEST_CHARS` hex characters of its SHA-256.
pub fn shown_id(id: &str) -> String {
    let plain = id.len() <= MAX_SHOWN_ID && id.chars().all(|next| next.is_ascii_alphanumeric() || matches!(next, '_' | '.' | '-'));
    if plain {
        id.to_owned()
    } else {
        let digest = format!("{:x}", Sha256::digest(id.as_bytes()));
        format!("{DIGEST_MARK}{}", digest.chars().take(DIGEST_CHARS).collect::<String>())
    }
}


/// One character as log-safe ASCII: printable ASCII (the backslash included) stays, anything else is escaped to printable ASCII, so escaping twice changes nothing.
pub fn escaped_once(character: char) -> String {
    if character.is_ascii_graphic() || character == ' ' {
        character.to_string()
    } else {
        character.escape_default().to_string()
    }
}


/// `text` cut at `max_chars` characters with a visible mark.
pub fn cut_text(text: &str, max_chars: usize) -> String {
    let kept: String = text.chars().take(max_chars).collect();
    if kept.len() < text.len() {
        format!("{kept}{CUT_MARK}")
    } else {
        kept
    }
}


/// A text for a log line: escaped once (a newline or ESC cannot forge a line, an already escaped label is not escaped again) and cut at `MAX_SHOWN_TEXT_CHARS`.
pub fn shown_text(text: &str) -> String {
    let escaped: String = text.chars().map(escaped_once).collect();
    cut_text(&escaped, MAX_SHOWN_TEXT_CHARS)
}


/// A path for a log line or an error label: lossy, escaped once, cut at `MAX_SHOWN_PATH_CHARS` so the reason after it is never the part that is cut.
pub fn shown_path(path: &Path) -> String {
    let escaped: String = path.to_string_lossy().chars().map(escaped_once).collect();
    cut_text(&escaped, MAX_SHOWN_PATH_CHARS)
}


#[derive(Debug, Error)]
pub enum FindingsError {
    #[error("malformed cursor")]
    BadCursor,
    #[error("the page size must be 1 to {MAX_FINDINGS_PAGE}")]
    BadPageSize,
    #[error("every connection is in use")]
    Busy,
    #[error("the read task failed")]
    Join,
    #[error("the store failed")]
    Store(#[from] StateError),
}


#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("the runtime could not start its workers: {0}")]
    Refused(#[source] std::io::Error),
}
