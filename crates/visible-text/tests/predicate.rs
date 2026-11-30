#[path = "common/types.rs"]
mod types;


use types::TestResult;
use unicode_general_category::{get_general_category, GeneralCategory};
use visible_text::{
    is_invisible, is_letter_or_number, is_mark, is_readable, is_variation_selector, is_wide_space, longest_mark_run, BLANK_CHARACTERS,
    MAX_MARKS_PER_BASE,
};


const EXPECTED_BLANKS: [u32; 17] = [
    0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180F, 0x2800, 0x3164, 0xFFA0, 0x13441, 0x13442, 0x13443, 0x13444, 0x13445, 0x13446, 0x16FE4, 0x1D159,
];


const RUN_OF_TWO: usize = 2;


const RUN_OF_THREE: usize = 3;


const RUN_OF_FOUR: usize = 4;


const SIX_MARKS: usize = 6;


const REFUSED_CATEGORIES: [&str; 6] = ["Cc", "Cf", "Co", "Cn", "Zl", "Zp"];


const LETTER_OR_NUMBER_CATEGORIES: [&str; 8] = ["Lu", "Ll", "Lt", "Lm", "Lo", "Nd", "Nl", "No"];


const MARK_CATEGORIES: [&str; 3] = ["Mn", "Mc", "Me"];


fn category_code(character: char) -> &'static str {
    match get_general_category(character) {
        GeneralCategory::Control => "Cc",
        GeneralCategory::Format => "Cf",
        GeneralCategory::PrivateUse => "Co",
        GeneralCategory::Unassigned => "Cn",
        GeneralCategory::LineSeparator => "Zl",
        GeneralCategory::ParagraphSeparator => "Zp",
        GeneralCategory::SpaceSeparator => "Zs",
        GeneralCategory::UppercaseLetter => "Lu",
        GeneralCategory::LowercaseLetter => "Ll",
        GeneralCategory::TitlecaseLetter => "Lt",
        GeneralCategory::ModifierLetter => "Lm",
        GeneralCategory::OtherLetter => "Lo",
        GeneralCategory::DecimalNumber => "Nd",
        GeneralCategory::LetterNumber => "Nl",
        GeneralCategory::OtherNumber => "No",
        GeneralCategory::NonspacingMark => "Mn",
        GeneralCategory::SpacingMark => "Mc",
        GeneralCategory::EnclosingMark => "Me",
        _ => "other",
    }
}


fn all_scalars() -> impl Iterator<Item = char> {
    (0..=char::MAX as u32).filter_map(char::from_u32)
}


fn in_blank_list(character: char) -> bool {
    EXPECTED_BLANKS.contains(&(character as u32))
}


fn in_selector_ranges(character: char) -> bool {
    ('\u{180B}'..='\u{180D}').contains(&character)
        || ('\u{FE00}'..='\u{FE0F}').contains(&character)
        || ('\u{E0100}'..='\u{E01EF}').contains(&character)
}


#[test]
fn the_blank_list_is_the_seventeen_of_the_call() -> TestResult {
    let actual: Vec<u32> = BLANK_CHARACTERS.iter().map(|blank| *blank as u32).collect();
    assert_eq!(actual, EXPECTED_BLANKS.to_vec());
    Ok(())
}


#[test]
fn a_walk_over_every_scalar_matches_an_independent_recomputation() -> TestResult {
    all_scalars().for_each(|character| {
        let code = category_code(character);
        let expected_invisible = REFUSED_CATEGORIES.contains(&code) || in_blank_list(character) || in_selector_ranges(character);
        assert_eq!(is_invisible(character), expected_invisible, "{character:?}");
        assert_eq!(is_variation_selector(character), in_selector_ranges(character), "{character:?}");
        assert_eq!(is_wide_space(character), code == "Zs" && character != ' ', "{character:?}");
        assert_eq!(
            is_letter_or_number(character),
            LETTER_OR_NUMBER_CATEGORIES.contains(&code),
            "{character:?}"
        );
        assert_eq!(is_mark(character), MARK_CATEGORIES.contains(&code), "{character:?}");
        assert_eq!(
            is_readable(&character.to_string()),
            is_letter_or_number(character) && !in_blank_list(character),
            "{character:?}"
        );
    });
    Ok(())
}


#[test]
fn each_blank_is_invisible_and_these_sit_outside_the_refused_categories() -> TestResult {
    BLANK_CHARACTERS.iter().for_each(|blank| assert!(is_invisible(*blank), "{blank:?}"));
    [
        '\u{034F}',
        '\u{115F}',
        '\u{3164}',
        '\u{2800}',
        '\u{16FE4}',
        '\u{1D159}',
        '\u{13441}',
        '\u{180F}',
    ]
    .iter()
    .for_each(|blank| assert!(!REFUSED_CATEGORIES.contains(&category_code(*blank)), "{blank:?}"));
    Ok(())
}


#[test]
fn neighbours_of_the_blanks_and_selectors_are_visible() -> TestResult {
    ['\u{13440}', '\u{13447}', '\u{1D158}', '\u{1D15A}', '\u{16FE3}', '\u{180A}', '\u{FE10}']
        .iter()
        .for_each(|neighbour| assert!(!is_invisible(*neighbour), "{neighbour:?}"));
    ['\u{180E}', '\u{180B}', '\u{180D}', '\u{FE00}', '\u{FE0F}', '\u{E0100}', '\u{E01EF}']
        .iter()
        .for_each(|refused| assert!(is_invisible(*refused), "{refused:?}"));
    ['\u{FDFF}', '\u{16FE5}', '\u{E00FF}', '\u{E01F0}']
        .iter()
        .for_each(|unassigned| assert_eq!(is_invisible(*unassigned), category_code(*unassigned) == "Cn", "{unassigned:?}"));
    Ok(())
}


#[test]
fn readable_text_needs_a_letter_or_number_that_is_not_a_blank() -> TestResult {
    [
        "",
        "   ",
        "\u{200B}",
        "\u{3164}",
        "\u{0301}",
        "\u{2800}",
        "\u{3000}",
        "\u{FFA0}\u{0301}",
        "\u{16FE4}",
    ]
    .iter()
    .for_each(|text| assert!(!is_readable(text), "{text:?}"));
    ["a", "e\u{0301}", "\u{0661}", "\u{216B}", "\u{00B2}", "\u{3164} a", "\u{3164}\u{0661}"]
        .iter()
        .for_each(|text| assert!(is_readable(text), "{text:?}"));
    Ok(())
}


#[test]
fn a_wide_space_is_every_space_separator_but_the_ascii_one() -> TestResult {
    assert!(!is_wide_space(' '));
    ['\u{00A0}', '\u{1680}', '\u{2000}', '\u{200A}', '\u{202F}', '\u{205F}', '\u{3000}']
        .iter()
        .for_each(|space| assert!(is_wide_space(*space), "{space:?}"));
    assert!(!is_wide_space('a') && !is_wide_space('\t'));
    Ok(())
}


#[test]
fn the_mark_run_resets_on_a_non_mark() -> TestResult {
    assert_eq!(longest_mark_run(""), 0);
    assert_eq!(longest_mark_run("abc"), 0);
    assert_eq!(longest_mark_run("a\u{0301}\u{0302}b\u{0301}"), RUN_OF_TWO);
    assert_eq!(longest_mark_run("a\u{0301}\u{0302}\u{0303}b\u{0301}\u{0302}"), RUN_OF_THREE);
    assert_eq!(longest_mark_run("a\u{0301}b\u{0301}\u{0302}\u{0303}\u{0304}"), RUN_OF_FOUR);
    assert_eq!(longest_mark_run("\u{0903}\u{20DD}\u{0301}"), RUN_OF_THREE);
    assert_eq!(MAX_MARKS_PER_BASE, SIX_MARKS);
    Ok(())
}


#[test]
fn the_parts_of_an_emoji_sequence_are_refused_and_the_emoji_is_not() -> TestResult {
    ['\u{200D}', '\u{E0067}', '\u{FE0F}']
        .iter()
        .for_each(|part| assert!(is_invisible(*part), "{part:?}"));
    assert!(!is_invisible('\u{1F600}'));
    Ok(())
}
