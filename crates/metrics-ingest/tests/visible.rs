mod common;


use common::types::TestResult;
use metrics_ingest::decode::{is_forbidden, text_problem};
use metrics_ingest::model::DropReason;
use unicode_general_category::{get_general_category, GeneralCategory};


const MAX_SCALAR: u32 = 0x10FFFF;


const WIDE_CAP: usize = 64;


const BLANKS: [char; 6] = ['\u{034F}', '\u{3164}', '\u{2800}', '\u{17B4}', '\u{13441}', '\u{1D159}'];


const VARIATION_SELECTORS: [char; 4] = ['\u{180B}', '\u{FE0F}', '\u{E0100}', '\u{E01EF}'];


const PRIVATE_AND_UNASSIGNED: [char; 5] = ['\u{E000}', '\u{F8FF}', '\u{F0000}', '\u{10FFFD}', '\u{0378}'];


const OLD_EXPLICIT: [char; 6] = ['\u{034f}', '\u{061c}', '\u{115f}', '\u{1160}', '\u{3164}', '\u{ffa0}'];


fn old_forbidden(character: char) -> bool {
    matches!(
        get_general_category(character),
        GeneralCategory::Control | GeneralCategory::Format | GeneralCategory::LineSeparator | GeneralCategory::ParagraphSeparator
    ) || OLD_EXPLICIT.contains(&character)
        || matches!(
            character,
            '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}' | '\u{2066}'..='\u{2069}' | '\u{feff}'
        )
}


#[test]
fn every_scalar_refused_before_is_still_refused() -> TestResult {
    let lost = (0..=MAX_SCALAR)
        .filter_map(char::from_u32)
        .filter(|character| old_forbidden(*character) && !is_forbidden(*character))
        .count();
    assert_eq!(lost, 0);
    Ok(())
}


#[test]
fn invisible_characters_are_refused() -> TestResult {
    BLANKS
        .iter()
        .chain(VARIATION_SELECTORS.iter())
        .chain(PRIVATE_AND_UNASSIGNED.iter())
        .for_each(|character| {
            assert!(is_forbidden(*character));
            assert!(text_problem(&format!("a{character}b"), WIDE_CAP) == Some(DropReason::ControlCharacter));
        });
    assert!(!is_forbidden('a') && !is_forbidden(' ') && !is_forbidden('\u{00A0}') && !is_forbidden('\u{3000}'));
    Ok(())
}
