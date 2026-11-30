use crate::limits::MAX_SAMPLE_CHARS;
use visible_text::is_invisible;


/// The backslash and every character `visible_text::is_invisible` refuses (controls, formats, separators, blanks, variation selectors).
pub fn is_unsafe_char(character: char) -> bool {
    character == '\\' || is_invisible(character)
}


/// Feed text for an error, a sample or a log: at most `MAX_SAMPLE_CHARS` characters, unsafe characters escaped, a cut says how much is omitted.
pub fn bounded_text(text: &str) -> String {
    let kept: String = text
        .chars()
        .take(MAX_SAMPLE_CHARS)
        .flat_map(|character| {
            if is_unsafe_char(character) {
                character.escape_unicode().collect::<Vec<char>>()
            } else {
                vec![character]
            }
        })
        .collect();
    let omitted = text.chars().count().saturating_sub(MAX_SAMPLE_CHARS);
    if omitted > 0 {
        format!("{kept}… [{omitted} omitted]")
    } else {
        kept
    }
}
