#[path = "common/types.rs"]
mod types;


use sbom::purl::text_is_hostile;
use types::TestResult;
use unicode_general_category::{get_general_category, GeneralCategory};


const OLD_CATEGORIES: [GeneralCategory; 7] = [
    GeneralCategory::Control,
    GeneralCategory::Format,
    GeneralCategory::LineSeparator,
    GeneralCategory::ParagraphSeparator,
    GeneralCategory::Surrogate,
    GeneralCategory::PrivateUse,
    GeneralCategory::Unassigned,
];


const OLD_RANGES: [(char, char); 9] = [
    ('\u{034f}', '\u{034f}'),
    ('\u{115f}', '\u{1160}'),
    ('\u{17b4}', '\u{17b5}'),
    ('\u{180b}', '\u{180d}'),
    ('\u{180f}', '\u{180f}'),
    ('\u{3164}', '\u{3164}'),
    ('\u{fe00}', '\u{fe0f}'),
    ('\u{ffa0}', '\u{ffa0}'),
    ('\u{e0100}', '\u{e01ef}'),
];


const NEWLY_REFUSED: [char; 9] = [
    '\u{2800}',
    '\u{13441}',
    '\u{13442}',
    '\u{13443}',
    '\u{13444}',
    '\u{13445}',
    '\u{13446}',
    '\u{16fe4}',
    '\u{1d159}',
];


fn old_predicate(character: char) -> bool {
    OLD_CATEGORIES.contains(&get_general_category(character)) || OLD_RANGES.iter().any(|(first, last)| (*first..=*last).contains(&character))
}


fn refused_now(character: &char) -> bool {
    text_is_hostile(&character.to_string())
}


#[test]
fn nothing_refused_before_is_accepted_now() -> TestResult {
    let lost: Vec<char> = ('\0'..=char::MAX)
        .filter(|character| old_predicate(*character) && !refused_now(character))
        .collect();
    assert!(lost.is_empty(), "{lost:?}");
    Ok(())
}


#[test]
fn the_only_new_refusals_are_the_blank_characters() -> TestResult {
    let gained: Vec<char> = ('\0'..=char::MAX)
        .filter(|character| !old_predicate(*character) && refused_now(character))
        .collect();
    assert_eq!(gained, NEWLY_REFUSED.to_vec());
    Ok(())
}


#[test]
fn ordinary_text_stays_accepted() -> TestResult {
    assert!(!text_is_hostile("libc6-dev_2.36 (amd64) é 日本"));
    Ok(())
}
