//! One predicate for text that renders blank, splits lines or hides what it spells, shared by every boundary that refuses it.
use unicode_general_category::{get_general_category, GeneralCategory};


/// The longest run of consecutive marks (Mn, Mc, Me) a public text may hold: it bounds the height of a stacked-mark title.
pub const MAX_MARKS_PER_BASE: usize = 6;


/// Characters that render blank outside the refused categories: fillers, Braille blank, Khmer vowels, Mongolian selector, Egyptian blanks, Khitan filler, musical glyph.
pub const BLANK_CHARACTERS: [char; 17] = [
    '\u{034F}',
    '\u{115F}',
    '\u{1160}',
    '\u{17B4}',
    '\u{17B5}',
    '\u{180F}',
    '\u{2800}',
    '\u{3164}',
    '\u{FFA0}',
    '\u{13441}',
    '\u{13442}',
    '\u{13443}',
    '\u{13444}',
    '\u{13445}',
    '\u{13446}',
    '\u{16FE4}',
    '\u{1D159}',
];


/// Variation selectors: `U+180B` to `U+180D`, `U+FE00` to `U+FE0F`, `U+E0100` to `U+E01EF`.
pub fn is_variation_selector(character: char) -> bool {
    matches!(character, '\u{180B}'..='\u{180D}' | '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}')
}


/// Invisible or spoofable: categories Cc, Cf, Co, Cn, Zl, Zp, the blank characters and the variation selectors.
pub fn is_invisible(character: char) -> bool {
    matches!(
        get_general_category(character),
        GeneralCategory::Control
            | GeneralCategory::Format
            | GeneralCategory::PrivateUse
            | GeneralCategory::Unassigned
            | GeneralCategory::LineSeparator
            | GeneralCategory::ParagraphSeparator
    ) || BLANK_CHARACTERS.contains(&character)
        || is_variation_selector(character)
}


/// A space separator other than U+0020 (identity overlay, not part of `is_invisible`).
pub fn is_wide_space(character: char) -> bool {
    character != ' ' && get_general_category(character) == GeneralCategory::SpaceSeparator
}


/// A letter or a number by general category (L*, N*).
pub fn is_letter_or_number(character: char) -> bool {
    matches!(
        get_general_category(character),
        GeneralCategory::UppercaseLetter
            | GeneralCategory::LowercaseLetter
            | GeneralCategory::TitlecaseLetter
            | GeneralCategory::ModifierLetter
            | GeneralCategory::OtherLetter
            | GeneralCategory::DecimalNumber
            | GeneralCategory::LetterNumber
            | GeneralCategory::OtherNumber
    )
}


/// A text that shows something: at least one letter or number that is not a blank character (marks never count).
pub fn is_readable(text: &str) -> bool {
    text.chars()
        .any(|character| is_letter_or_number(character) && !BLANK_CHARACTERS.contains(&character))
}


/// A mark: Mn, Mc or Me.
pub fn is_mark(character: char) -> bool {
    matches!(
        get_general_category(character),
        GeneralCategory::NonspacingMark | GeneralCategory::SpacingMark | GeneralCategory::EnclosingMark
    )
}


/// The longest run of consecutive mark characters in the text.
pub fn longest_mark_run(text: &str) -> usize {
    text.chars()
        .fold((0, 0), |(run, longest): (usize, usize), character| {
            let next = if is_mark(character) { run + 1 } else { 0 };
            (next, longest.max(next))
        })
        .1
}
