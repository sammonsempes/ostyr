//! Device strings for display: lossy UTF-8, invisible characters replaced, cut at a character boundary with a visible marker.

use visible_text::is_invisible;


pub const MAX_STRING_BYTES: usize = 255;


pub const REPLACEMENT: char = '\u{FFFD}';


pub fn describe(bytes: &[u8]) -> String {
    let text: String = String::from_utf8_lossy(bytes)
        .chars()
        .map(|character| if is_invisible(character) { REPLACEMENT } else { character })
        .collect();
    cut(text)
}


pub fn cut(text: String) -> String {
    let boundary = (0..=MAX_STRING_BYTES).rev().find(|index| text.is_char_boundary(*index)).unwrap_or(0);
    match (text.len() > MAX_STRING_BYTES, text.get(..boundary)) {
        (true, Some(prefix)) => format!("{prefix}[cut, {} bytes]", text.len() - boundary),
        _ => text,
    }
}
