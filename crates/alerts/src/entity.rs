use crate::store::MAX_ENTITY_CHARS;
use data_encoding::HEXLOWER;
use ecs_normalise::suricata::{is_unsafe, REPLACEMENT};
use sha2::{Digest, Sha256};
use unicode_general_category::{get_general_category, GeneralCategory};


pub const MAX_ENTITY_SOURCE_CHARS: usize = 1_024;


pub const ENTITY_CUT_OPEN: &str = "[cut sha256:";


pub const ENTITY_DIGEST_HEX: usize = 32;


pub const ENTITY_CUT_MARK_CHARS: usize = ENTITY_CUT_OPEN.len() + ENTITY_DIGEST_HEX + 1;


pub const ENTITY_CUT_CLOSE: char = ']';


/// The text an alert stores as `host_name` or `user_name`, from the source text of one producer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntityText {
    Named(String),
    Absent,
    TooLong,
}


fn map_chars(chars: &[char]) -> Vec<char> {
    let kept = chars.iter().rposition(|found| !found.is_ascii_whitespace()).map_or(0, |last| last + 1);
    chars
        .iter()
        .enumerate()
        .map(|(position, found)| {
            let space = !found.is_ascii() && get_general_category(*found) == GeneralCategory::SpaceSeparator;
            if position >= kept || space || is_unsafe(*found) {
                REPLACEMENT
            } else {
                *found
            }
        })
        .collect()
}


fn cut_mapped(mapped: &[char]) -> String {
    let text: String = mapped.iter().collect();
    if mapped.len() <= MAX_ENTITY_CHARS && !text.contains(ENTITY_CUT_OPEN) {
        text
    } else {
        let digest = HEXLOWER.encode(&Sha256::digest(text.as_bytes()));
        let prefix: String = mapped.iter().take(MAX_ENTITY_CHARS - ENTITY_CUT_MARK_CHARS).collect();
        let hex: String = digest.chars().take(ENTITY_DIGEST_HEX).collect();
        format!("{prefix}{ENTITY_CUT_OPEN}{hex}{ENTITY_CUT_CLOSE}")
    }
}


/// The source characters scanned: at most `MAX_ENTITY_SOURCE_CHARS` + 1.
pub fn source_chars(source: &str) -> Vec<char> {
    source.chars().take(MAX_ENTITY_SOURCE_CHARS + 1).collect()
}


/// The one entity text: empty is `Absent`, over `MAX_ENTITY_SOURCE_CHARS` is `TooLong`, else mapped and cut with a digest mark.
pub fn entity_text(source: &str) -> EntityText {
    let chars = source_chars(source);
    if chars.is_empty() {
        EntityText::Absent
    } else if chars.len() > MAX_ENTITY_SOURCE_CHARS {
        EntityText::TooLong
    } else {
        EntityText::Named(cut_mapped(&map_chars(&chars)))
    }
}


/// True when the text is at most `MAX_ENTITY_CHARS` characters and the mapping would change nothing.
pub fn is_entity_text(text: &str) -> bool {
    let chars: Vec<char> = text.chars().take(MAX_ENTITY_CHARS + 1).collect();
    chars.len() <= MAX_ENTITY_CHARS && map_chars(&chars) == chars
}
