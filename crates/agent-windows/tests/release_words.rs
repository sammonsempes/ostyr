#[path = "common/types.rs"]
mod types;


use agent_windows::release_words::{packed_version, version_words, WordsError, WORD_COUNT};
use types::TestResult;


const SMALL_WORDS: [u16; WORD_COUNT] = [1, 2, 3, 0];


const LARGEST_WORDS: [u16; WORD_COUNT] = [65_535, 65_535, 65_535, 0];


const SEVEN_EIGHT_NINE: [u16; WORD_COUNT] = [7, 8, 9, 0];


const PACKED_SMALL: u64 = 0x0001_0002_0003_0000;


const PACKED_SEVEN_EIGHT_NINE: u64 = 0x0007_0008_0009_0000;


const TWO_PARTS: usize = 2;


const FOUR_PARTS: usize = 4;


#[test]
fn a_release_version_gives_three_words_and_a_zero() -> TestResult {
    assert_eq!(version_words("1.2.3")?, SMALL_WORDS);
    assert_eq!(version_words("65535.65535.65535")?, LARGEST_WORDS);
    Ok(())
}


#[test]
fn a_part_above_the_pe_word_limit_is_refused_by_name() -> TestResult {
    assert_eq!(version_words("0.65536.0"), Err(WordsError::AbovePeLimit("65536".to_string())));
    let message = version_words("1.0.65536").err().ok_or("expected a refusal")?.to_string();
    assert!(message.contains("65536") && message.contains("65535"), "{message}");
    Ok(())
}


#[test]
fn a_wrong_part_count_or_a_non_number_is_refused() -> TestResult {
    assert_eq!(version_words("1.2"), Err(WordsError::PartCount(TWO_PARTS)));
    assert_eq!(version_words("1.2.3.4"), Err(WordsError::PartCount(FOUR_PARTS)));
    assert!(matches!(version_words("1.x.3"), Err(WordsError::NotANumber(part, _)) if part == "x"));
    assert!(matches!(version_words(""), Err(WordsError::NotANumber(_, _))));
    let message = version_words("1.x.3").err().ok_or("expected a refusal")?.to_string();
    assert!(message.contains("not a number"), "{message}");
    let count = version_words("1.2").err().ok_or("expected a refusal")?.to_string();
    assert!(count.contains("2 parts"), "{count}");
    Ok(())
}


#[test]
fn the_packed_value_puts_the_major_in_the_top_word() -> TestResult {
    assert_eq!(packed_version(SMALL_WORDS), PACKED_SMALL);
    assert_eq!(packed_version(version_words("7.8.9")?), PACKED_SEVEN_EIGHT_NINE);
    assert_eq!(version_words("7.8.9")?, SEVEN_EIGHT_NINE);
    Ok(())
}
