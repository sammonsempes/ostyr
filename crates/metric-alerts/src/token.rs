//! The one text grammar shared by rule ids and the texts that reach an alert title.

use sha2::{Digest, Sha256};


pub const MAX_TOKEN_CHARS: usize = 100;


pub const TOKEN_PUNCTUATION: &str = "._+-:@/~^";


pub const DIGEST_CHARS: usize = 12;


pub const DIGEST_MARK: char = '#';


/// At most `MAX_TOKEN_CHARS` characters: one that `first` admits, then alphanumerics and `TOKEN_PUNCTUATION`.
pub fn token_after(text: &str, first: fn(char) -> bool) -> bool {
    let mut characters = text.chars();
    text.chars().take(MAX_TOKEN_CHARS + 1).count() <= MAX_TOKEN_CHARS
        && characters.next().is_some_and(first)
        && characters.all(|next| next.is_ascii_alphanumeric() || TOKEN_PUNCTUATION.contains(next))
}


/// A token starts with an alphanumeric or `@`, so never with a `-`.
pub fn is_token(text: &str) -> bool {
    token_after(text, |first| first.is_ascii_alphanumeric() || first == '@')
}


/// A path of a file system: `/`, then token characters. Never a rule id.
pub fn is_path(text: &str) -> bool {
    token_after(text, |first| first == '/')
}


/// The text itself when it is a token or a path, else `#` and the first `DIGEST_CHARS` hex characters of its SHA-256: visible, stable, and free of raw bytes.
pub fn shown(text: &str) -> String {
    if is_token(text) || is_path(text) {
        text.to_owned()
    } else {
        let digest = format!("{:x}", Sha256::digest(text.as_bytes()));
        format!("{DIGEST_MARK}{}", digest.chars().take(DIGEST_CHARS).collect::<String>())
    }
}
