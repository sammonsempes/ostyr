use crate::common::types::{Entries, TestResult};
use crate::common::{sensitive_command, signing_key, SENSITIVE_ID, SENSITIVE_SEED};
use crate::quarantine::{quarantine, refused_at_both, scan, GOOD_SHA, MARKER};
use agent_command::action::{is_hidden_character, valid_agent_path};
use agent_command::error::ActionError;
use agent_command::lookalike::{ACCEPTED_LOOKALIKES, DOT_LIKES, EXTRA_DOT_LIKES, EXTRA_SEPARATORS, SEPARATOR_LOOKALIKES};
use agent_command::sign::{memory_signer, sign_command};
use std::collections::BTreeSet;
use std::error::Error;
use tempfile::tempdir;
use unicode_general_category::{get_general_category, GeneralCategory};
use unicode_normalization::UnicodeNormalization;
use visible_text::is_mark;


const HEX_RADIX: u32 = 16;


const FIRST_NON_ASCII: u32 = 0x80;


const SOURCE_DEPTH: usize = 8;


const EXTRACT: &str = include_str!("../data/confusables-18.0.0-dot-slash.txt");


const HEADER_VERSION: &str = "# Version: 18.0.0";


const HEADER_DATE: &str = "# Date: 2026-08-06, 01:05:35 GMT";


const ACCEPTED: &str = "\u{66A}\u{FF05}\u{FE6A}\u{2030}\u{609}\u{2031}\u{60A}\u{2052}";


const MIDDLE_DOT: char = '\u{B7}';


const MODIFIER_DOT: char = '\u{2F3}';


fn hex_char(text: &str) -> Result<char, Box<dyn Error>> {
    let value = u32::from_str_radix(text.trim(), HEX_RADIX)?;
    Ok(char::from_u32(value).ok_or("scalar")?)
}


fn parse_entries(text: &str) -> Result<Entries, Box<dyn Error>> {
    text.lines()
        .map(|line| line.trim_start_matches('\u{FEFF}'))
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        .map(|line| -> Result<(char, Vec<char>), Box<dyn Error>> {
            let mut fields = line.split(';');
            let source = hex_char(fields.next().ok_or("source")?)?;
            let prototype = fields
                .next()
                .ok_or("prototype")?
                .split_whitespace()
                .map(hex_char)
                .collect::<Result<Vec<char>, Box<dyn Error>>>()?;
            Ok((source, prototype))
        })
        .collect()
}


fn is_letter_digit_or_mark(character: char) -> bool {
    matches!(
        get_general_category(character),
        GeneralCategory::UppercaseLetter
            | GeneralCategory::LowercaseLetter
            | GeneralCategory::TitlecaseLetter
            | GeneralCategory::ModifierLetter
            | GeneralCategory::OtherLetter
            | GeneralCategory::DecimalNumber
            | GeneralCategory::NonspacingMark
            | GeneralCategory::SpacingMark
            | GeneralCategory::EnclosingMark
    )
}


fn nfkc_separators() -> BTreeSet<char> {
    (FIRST_NON_ASCII..=u32::from(char::MAX))
        .filter_map(char::from_u32)
        .filter(|character| {
            let folded: String = std::iter::once(*character).nfkc().collect();
            folded.contains('.') || folded.contains('/')
        })
        .collect()
}


fn confusable_separators(entries: &Entries) -> BTreeSet<char> {
    entries
        .iter()
        .filter(|(source, prototype)| {
            !source.is_ascii() && prototype.iter().any(|found| *found == '.' || *found == '/') && !is_letter_digit_or_mark(*source)
        })
        .map(|(source, _)| *source)
        .collect()
}


fn confusable_dots(entries: &Entries) -> BTreeSet<char> {
    entries
        .iter()
        .filter(|(source, prototype)| {
            let only_dots = !prototype.is_empty() && prototype.iter().all(|found| *found == '.') && is_letter_digit_or_mark(*source);
            only_dots || prototype == &[MIDDLE_DOT] || prototype == &[MODIFIER_DOT]
        })
        .map(|(source, _)| *source)
        .chain([MIDDLE_DOT, MODIFIER_DOT])
        .collect()
}


fn accepted_list() -> BTreeSet<char> {
    ACCEPTED
        .chars()
        .chain('\u{BC}'..='\u{BE}')
        .chain('\u{2150}'..='\u{215E}')
        .chain(['\u{2189}'])
        .collect()
}


fn nfkc_text(text: &str) -> String {
    text.nfkc().collect()
}


fn expected_separator(character: char) -> bool {
    !character.is_ascii()
        && !ACCEPTED_LOOKALIKES.contains(&character)
        && (SEPARATOR_LOOKALIKES.contains(&character)
            || EXTRA_SEPARATORS.contains(&character)
            || nfkc_text(&character.to_string())
                .chars()
                .any(|folded| folded == '.' || folded == '/' || SEPARATOR_LOOKALIKES.contains(&folded)))
}


fn expected_dot_like(component: &str) -> bool {
    !component.is_ascii()
        && nfkc_text(component)
            .chars()
            .filter(|character| !is_mark(*character))
            .all(|character| character == '.' || character == ' ' || DOT_LIKES.contains(&character) || EXTRA_DOT_LIKES.contains(&character))
}


fn all_scalars() -> impl Iterator<Item = char> {
    (FIRST_NON_ASCII..=u32::from(char::MAX)).filter_map(char::from_u32)
}


fn refused_scan_and_quarantine(path: &str) -> TestResult {
    let dir = tempdir()?;
    assert!(!valid_agent_path(path), "{path:?}");
    refused_at_both(&scan(path), &ActionError::ScanPath, dir.path())?;
    refused_at_both(&quarantine(path, GOOD_SHA, 1), &ActionError::QuarantinePath, dir.path())
}


#[test]
fn the_nfkc_part_of_the_separator_list_is_recomputed_over_every_scalar() -> TestResult {
    let accepted = accepted_list();
    let nfkc = nfkc_separators();
    assert!(nfkc.contains(&'\u{FF0E}') && nfkc.contains(&'\u{2024}') && !nfkc.contains(&'\u{2044}'));
    nfkc.iter()
        .filter(|character| !accepted.contains(character))
        .for_each(|character| assert!(SEPARATOR_LOOKALIKES.contains(character), "{character:?}"));
    Ok(())
}


#[test]
fn both_consts_equal_the_pinned_confusables_extract() -> TestResult {
    assert!(EXTRACT.contains(HEADER_VERSION) && EXTRACT.contains(HEADER_DATE));
    let entries = parse_entries(EXTRACT)?;
    assert!(!entries.is_empty());
    let accepted = accepted_list();
    let expected_separators: BTreeSet<char> = nfkc_separators()
        .union(&confusable_separators(&entries))
        .copied()
        .filter(|character| !accepted.contains(character))
        .collect();
    let found_separators: BTreeSet<char> = SEPARATOR_LOOKALIKES.iter().copied().collect();
    assert_eq!(found_separators, expected_separators);
    assert_eq!(found_separators.len(), SEPARATOR_LOOKALIKES.len());
    let found_dots: BTreeSet<char> = DOT_LIKES.iter().copied().collect();
    assert_eq!(found_dots, confusable_dots(&entries));
    assert_eq!(found_dots.len(), DOT_LIKES.len());
    assert!(found_separators.is_disjoint(&found_dots));
    assert!(SEPARATOR_LOOKALIKES.iter().chain(DOT_LIKES).all(|character| !character.is_ascii()));
    Ok(())
}


#[test]
fn every_separator_lookalike_is_refused_between_letters_and_last_for_scan_and_quarantine() -> TestResult {
    SEPARATOR_LOOKALIKES.iter().try_for_each(|character| -> TestResult {
        refused_scan_and_quarantine(&format!("/tmp/a{character}b"))?;
        refused_scan_and_quarantine(&format!("/tmp/a{character}"))
    })
}


#[test]
fn every_dot_like_is_refused_alone_and_doubled_as_a_component() -> TestResult {
    DOT_LIKES.iter().try_for_each(|character| -> TestResult {
        refused_scan_and_quarantine(&format!("/tmp/{character}"))?;
        refused_scan_and_quarantine(&format!("/tmp/{character}{character}/etc"))
    })
}


#[test]
fn dot_like_components_with_dots_spaces_and_marks_are_refused() -> TestResult {
    [
        "/tmp/\u{A4FA}",
        "/tmp/\u{660}\u{660}",
        "/tmp/\u{B7}\u{B7}",
        "/tmp/\u{3002}\u{3002}",
        "/tmp/.\u{660}",
        "/tmp/\u{B7} \u{B7}",
    ]
    .iter()
    .try_for_each(|path| refused_scan_and_quarantine(path))
}


#[test]
fn a_trailing_space_and_a_mark_after_a_space_are_refused() -> TestResult {
    [
        "/tmp/x ",
        "/tmp/.. ",
        "/tmp/ ",
        "/tmp/ \u{323}\u{323}/etc",
        "/tmp/a \u{301}b",
        "/tmp/AC\u{2044}DC.mp3",
    ]
    .iter()
    .try_for_each(|path| refused_scan_and_quarantine(path))
}


#[test]
fn ordinary_names_with_marks_dots_and_inner_spaces_stay_valid() -> TestResult {
    [
        "/tmp/cafe\u{301}",
        "/tmp/.bashrc",
        "/tmp/...",
        "/tmp/a b",
        "/tmp/a  b",
        "/tmp/. .",
        "/tmp/col\u{B7}legi",
        "/tmp/\u{30CE}\u{30FC}\u{30C8}",
        "/tmp/\u{662}\u{660}\u{662}\u{664}",
        "/tmp/\u{4F1A}\u{8B70}\u{3002}\u{30E1}\u{30E2}",
        "/tmp/\u{A4FA}x",
        "/tmp/100\u{FF05}.txt",
        "/tmp/1\u{BD}.txt",
        "/tmp/a\u{2030}b",
    ]
    .iter()
    .for_each(|path| assert!(valid_agent_path(path), "{path:?}"));
    Ok(())
}


#[test]
fn a_refused_look_alike_path_leaves_no_marker_in_any_text() -> TestResult {
    let path = format!("/tmp/{MARKER}\u{2044}x");
    let signer = memory_signer(signing_key(SENSITIVE_SEED));
    let error = sign_command(&sensitive_command(1, scan(&path)), SENSITIVE_ID, &signer)
        .err()
        .ok_or("signed")?;
    let texts: Vec<String> = std::iter::successors(Some(&error as &dyn Error), |found| (*found).source())
        .take(SOURCE_DEPTH)
        .flat_map(|found| [found.to_string(), format!("{found:?}")])
        .collect();
    assert!(texts.iter().all(|text| !text.contains(MARKER) && !text.contains('\u{2044}')));
    Ok(())
}


#[test]
fn the_full_scalar_walk_matches_the_separator_closure_and_the_dot_like_closure() -> TestResult {
    all_scalars()
        .filter(|character| !is_hidden_character(*character))
        .try_for_each(|character| -> TestResult {
            let between = format!("/tmp/a{character}b");
            assert_eq!(valid_agent_path(&between), !expected_separator(character), "{character:?}");
            let alone = format!("/tmp/{character}/etc");
            let doubled = format!("/tmp/{character}{character}/etc");
            let leading_mark = is_mark(character);
            assert_eq!(
                valid_agent_path(&alone),
                !leading_mark && !expected_separator(character) && !expected_dot_like(&character.to_string()),
                "{character:?}"
            );
            assert_eq!(
                valid_agent_path(&doubled),
                !leading_mark && !expected_separator(character) && !expected_dot_like(&format!("{character}{character}")),
                "{character:?}"
            );
            Ok(())
        })
}


#[test]
fn the_nfkc_preimages_of_the_separators_are_refused() -> TestResult {
    [
        "/tmp/\u{33A8}",
        "/tmp/\u{33AF}",
        "/tmp/a\u{33A8}b",
        "/tmp/\u{1F67C}",
        "/tmp/a\u{2E4A}b",
        "/tmp/a\u{1F67C}",
    ]
    .iter()
    .try_for_each(|path| refused_scan_and_quarantine(path))
}


#[test]
fn the_dot_like_closure_follows_the_compatibility_form_and_drops_marks_after_it() -> TestResult {
    [
        "/tmp/\u{387}",
        "/tmp/\u{387}\u{387}/etc",
        "/tmp/\u{FE12}\u{FE12}/etc",
        "/tmp/\u{10782}\u{10782}/etc",
        "/tmp/.\u{387}",
        "/tmp/\u{B7}\u{B7}\u{301}/etc",
        "/tmp/\u{B7}\u{301}\u{B7}",
        "/tmp/\u{387}\u{301}\u{387}",
        "/tmp/\u{2D9}\u{2D9}",
        "/tmp/\u{A8}",
        "/tmp/\u{2E33}",
        "/tmp/\u{2E33}\u{2E33}",
    ]
    .iter()
    .try_for_each(|path| refused_scan_and_quarantine(path))
}


#[test]
fn accepted_scalars_and_names_stay_valid() -> TestResult {
    [
        "/tmp/col\u{B7}legi",
        "/tmp/co\u{140}legi",
        "/tmp/\u{4F1A}\u{8B70}\u{3002}\u{30E1}\u{30E2}",
        "/tmp/\u{662}\u{660}\u{662}\u{664}",
        "/tmp/100\u{FF05}.txt",
        "/tmp/1\u{BD}.txt",
        "/tmp/a\u{2150}b",
        "/tmp/a\u{2151}b",
        "/tmp/a\u{2152}b",
        "/tmp/a\u{2189}b",
        "/tmp/a\u{30CE}b",
        "/tmp/cafe\u{301}",
        "/tmp/.bashrc",
        "/tmp/...",
        "/tmp/a b",
        "/tmp/ ../etc",
        "/tmp/\u{22EF}/etc",
    ]
    .iter()
    .for_each(|path| assert!(valid_agent_path(path), "{path:?}"));
    assert!(!valid_agent_path("/tmp/a\u{215F}b"));
    assert!(ACCEPTED_LOOKALIKES.iter().all(|character| !character.is_ascii()));
    Ok(())
}
