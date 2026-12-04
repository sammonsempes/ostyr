use serde_json::error::Category;
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use time::macros::format_description;
use time::Date;
use visible_text::{is_invisible, is_readable, is_wide_space, longest_mark_run, MAX_MARKS_PER_BASE};


pub const MAX_NAME_BYTES: usize = 255;


pub const MAX_DISPLAY_BYTES: usize = 128;


pub const MAX_RELEASE_BYTES: usize = 32;


pub const PATCH_BYTES: usize = 10;


pub const MIN_PATCH_YEAR: i32 = 2000;


pub const RAW_ESCAPE_FACTOR: usize = 6;


pub const RAW_QUOTES: usize = 2;


pub const DIGEST_PREFIX_BYTES: usize = 4;


pub const ENCRYPTION_UNSUPPORTED: u8 = 0;


pub const ENCRYPTION_INACTIVE: u8 = 1;


pub const ENCRYPTION_ACTIVATING: u8 = 2;


pub const ENCRYPTION_ACTIVE: u8 = 3;


pub const ENCRYPTION_ACTIVE_DEFAULT_KEY: u8 = 4;


pub const ENCRYPTION_ACTIVE_PER_USER: u8 = 5;


/// A field of a report that was refused alone, with a fixed reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldRefusal {
    pub field: &'static str,
    pub reason: &'static str,
}


/// The `DevicePolicyManager` `ENCRYPTION_STATUS_*` values; any other number is kept as `Unknown`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptionStatus {
    Unsupported,
    Inactive,
    Activating,
    Active,
    ActiveDefaultKey,
    ActivePerUser,
    Unknown(u8),
}


/// Fixed name of a serde_json error category: the error itself holds peer text and is never kept.
pub fn category_of(category: Category) -> &'static str {
    match category {
        Category::Io => "io",
        Category::Syntax => "syntax",
        Category::Data => "data",
        Category::Eof => "eof",
    }
}


/// First bytes of the SHA-256 of a token, in hex: names a refused entry without printing any of its text.
pub fn digest_prefix(token: &str) -> String {
    Sha256::digest(token.as_bytes())
        .iter()
        .take(DIGEST_PREFIX_BYTES)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}


/// A JSON string read only after its raw length is checked against the cap.
pub fn text_of(raw: Option<&RawValue>, max_bytes: usize) -> Result<String, &'static str> {
    let cap = max_bytes.saturating_mul(RAW_ESCAPE_FACTOR).saturating_add(RAW_QUOTES);
    match raw {
        None => Err("missing"),
        Some(value) if value.get().len() > cap => Err("too long"),
        Some(value) => serde_json::from_str::<String>(value.get()).map_err(|_| "wrong type"),
    }
}


/// The reason a display text is refused: empty, long, invisible, wide space, stacked marks or nothing readable.
pub fn display_problem(text: &str) -> Option<&'static str> {
    if text.is_empty() {
        Some("empty")
    } else if text.len() > MAX_DISPLAY_BYTES {
        Some("too long")
    } else if text.chars().any(is_invisible) {
        Some("invisible character")
    } else if text.chars().any(is_wide_space) {
        Some("wide space")
    } else if longest_mark_run(text) > MAX_MARKS_PER_BASE {
        Some("stacked marks")
    } else if is_readable(text) {
        None
    } else {
        Some("unreadable")
    }
}


/// A display text (model, manufacturer, version name) read and checked.
pub fn display_text(raw: Option<&RawValue>) -> Result<String, &'static str> {
    let text = text_of(raw, MAX_DISPLAY_BYTES)?;
    match display_problem(&text) {
        Some(reason) => Err(reason),
        None => Ok(text),
    }
}


/// The reason a package name is refused: segments `[A-Za-z][A-Za-z0-9_]*` joined by single dots, 255 bytes at most.
pub fn name_problem(name: &str) -> Option<&'static str> {
    if name.is_empty() {
        Some("empty")
    } else if name.len() > MAX_NAME_BYTES {
        Some("too long")
    } else if name.split('.').all(segment_is_valid) {
        None
    } else {
        Some("bad segment")
    }
}


/// One package name segment: an ASCII letter then ASCII letters, digits or underscores.
pub fn segment_is_valid(segment: &str) -> bool {
    let mut characters = segment.chars();
    characters.next().is_some_and(|first| first.is_ascii_alphabetic()) && characters.all(|next| next.is_ascii_alphanumeric() || next == '_')
}


/// The reason an Android release is refused: 1 to 32 bytes of `[A-Za-z0-9._ -]`.
pub fn release_problem(release: &str) -> Option<&'static str> {
    if release.is_empty() {
        Some("empty")
    } else if release.len() > MAX_RELEASE_BYTES {
        Some("too long")
    } else if release
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | ' ' | '-'))
    {
        None
    } else {
        Some("bad character")
    }
}


/// A security patch date: ten bytes `YYYY-MM-DD`, a real date from 2000-01-01.
pub fn patch_date(raw: Option<&RawValue>) -> Result<Date, &'static str> {
    let text = text_of(raw, PATCH_BYTES)?;
    if text.is_empty() {
        Err("empty")
    } else if text.len() != PATCH_BYTES {
        Err("bad date")
    } else {
        match Date::parse(&text, format_description!("[year]-[month]-[day]")) {
            Ok(date) if date.year() >= MIN_PATCH_YEAR => Ok(date),
            Ok(_) => Err("out of range"),
            Err(_) => Err("bad date"),
        }
    }
}


/// The `ENCRYPTION_STATUS_*` constant of a number.
pub fn encryption_of(value: u8) -> EncryptionStatus {
    match value {
        ENCRYPTION_UNSUPPORTED => EncryptionStatus::Unsupported,
        ENCRYPTION_INACTIVE => EncryptionStatus::Inactive,
        ENCRYPTION_ACTIVATING => EncryptionStatus::Activating,
        ENCRYPTION_ACTIVE => EncryptionStatus::Active,
        ENCRYPTION_ACTIVE_DEFAULT_KEY => EncryptionStatus::ActiveDefaultKey,
        ENCRYPTION_ACTIVE_PER_USER => EncryptionStatus::ActivePerUser,
        other => EncryptionStatus::Unknown(other),
    }
}


/// True for the states that encrypt storage (`Unknown` is not encrypted).
pub fn is_encrypted(status: EncryptionStatus) -> bool {
    matches!(
        status,
        EncryptionStatus::Active | EncryptionStatus::ActiveDefaultKey | EncryptionStatus::ActivePerUser
    )
}
