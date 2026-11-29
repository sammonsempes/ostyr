mod types;


use alerts::entity::{
    entity_text, is_entity_text, source_chars, EntityText, ENTITY_CUT_MARK_CHARS, ENTITY_CUT_OPEN, ENTITY_DIGEST_HEX, MAX_ENTITY_SOURCE_CHARS,
};
use alerts::store::MAX_ENTITY_CHARS;
use data_encoding::HEXLOWER;
use ecs_normalise::suricata::clean_identity;
use sha2::{Digest, Sha256};
use types::TestResult;


const NORMALISER_CUT_SOURCE: usize = 300;


const EXPECTED_MARK_CHARS: usize = 45;


const EXPECTED_PREFIX_CHARS: usize = 211;


const LITERAL_CHARS: usize = 15;


const EXTRA_CHARS: usize = 5;


const HUGE_FACTOR: usize = 4;


const SHORT_SOURCE_CHARS: usize = 2;


const CJK: &str = "語";


fn named(source: &str) -> Result<String, String> {
    match entity_text(source) {
        EntityText::Named(text) => Ok(text),
        other => Err(format!("not named: {other:?}")),
    }
}


fn digest_form(prefix_source: &str, whole: &str) -> String {
    let prefix: String = prefix_source.chars().take(MAX_ENTITY_CHARS - ENTITY_CUT_MARK_CHARS).collect();
    let digest = HEXLOWER.encode(&Sha256::digest(whole.as_bytes()));
    let hex: String = digest.chars().take(ENTITY_DIGEST_HEX).collect();
    format!("{prefix}{ENTITY_CUT_OPEN}{hex}]")
}


#[test]
fn consts_add_up() -> TestResult {
    assert_eq!(ENTITY_CUT_MARK_CHARS, EXPECTED_MARK_CHARS);
    assert_eq!(MAX_ENTITY_CHARS - ENTITY_CUT_MARK_CHARS, EXPECTED_PREFIX_CHARS);
    Ok(())
}


#[test]
fn absent_and_too_long() -> TestResult {
    assert_eq!(entity_text(""), EntityText::Absent);
    assert_eq!(entity_text(&"a".repeat(MAX_ENTITY_SOURCE_CHARS + 1)), EntityText::TooLong);
    assert_eq!(entity_text(&CJK.repeat(MAX_ENTITY_SOURCE_CHARS + 1)), EntityText::TooLong);
    Ok(())
}


#[test]
fn source_bound_1024_is_named() -> TestResult {
    let source = CJK.repeat(MAX_ENTITY_SOURCE_CHARS);
    let text = named(&source)?;
    assert_eq!(text, digest_form(&source, &source));
    assert_eq!(text.chars().count(), MAX_ENTITY_CHARS);
    Ok(())
}


#[test]
fn source_bound_1025_is_too_long_whatever_follows() -> TestResult {
    let source = format!("{}\u{202e}", "a".repeat(MAX_ENTITY_SOURCE_CHARS));
    assert_eq!(entity_text(&source), EntityText::TooLong);
    Ok(())
}


#[test]
fn cjk_256_kept_and_257_cut() -> TestResult {
    let exact = CJK.repeat(MAX_ENTITY_CHARS);
    assert_eq!(named(&exact)?, exact);
    let over = CJK.repeat(MAX_ENTITY_CHARS + 1);
    let text = named(&over)?;
    assert_eq!(text, digest_form(&over, &over));
    assert_eq!(text.chars().count(), MAX_ENTITY_CHARS);
    Ok(())
}


#[test]
fn digest_covers_the_whole_text() -> TestResult {
    let first = format!("{}x", "a".repeat(MAX_ENTITY_CHARS + EXTRA_CHARS));
    let second = format!("{}y", "a".repeat(MAX_ENTITY_CHARS + EXTRA_CHARS));
    assert_ne!(named(&first)?, named(&second)?);
    assert_eq!(named(&first)?, digest_form(&first, &first));
    Ok(())
}


#[test]
fn equals_clean_identity_on_a_corpus() -> TestResult {
    let corpus = [
        "alice",
        "CORP\\alice",
        "CORP\\u{5c}alice",
        "a b",
        "a ",
        "a  ",
        "a\t",
        "a \t",
        "a\u{a0}b",
        "a\u{a0}",
        "x\u{202e}y",
        "x\u{fe0f}",
        "\u{3164}",
        "tab\there",
        "nul\u{0}x",
        "語語語",
        "\u{e000}\u{2028}\u{2029}\u{ad}",
        "  ",
        "a\u{2003}b \u{a0} ",
    ];
    corpus.iter().try_for_each(|source| -> TestResult {
        assert_eq!(named(source)?, clean_identity(source), "{source:?}");
        Ok(())
    })?;
    let long = "b".repeat(MAX_ENTITY_CHARS);
    assert_eq!(named(&long)?, clean_identity(&long));
    Ok(())
}


#[test]
fn replaced_characters_are_fffd() -> TestResult {
    assert_eq!(named("a\u{fe0f}")?, "a\u{fffd}");
    assert_eq!(named("a\u{3164}")?, "a\u{fffd}");
    assert_eq!(named("a\u{a0}b")?, "a\u{fffd}b");
    assert_eq!(named("ab ")?, "ab\u{fffd}");
    assert_eq!(named("a\u{0}b")?, "a\u{fffd}b");
    assert_eq!(named("a b")?, "a b");
    Ok(())
}


#[test]
fn backslash_stays_raw() -> TestResult {
    let literal = named("CORP\\u{5c}alice")?;
    assert_eq!(literal, "CORP\\u{5c}alice");
    assert_eq!(literal.chars().count(), LITERAL_CHARS);
    assert_ne!(literal, named("CORP\\alice")?);
    assert_eq!(named("CORP\\alice")?, "CORP\\alice");
    assert_eq!(named("a\u{202e}b")?, "a\u{fffd}b");
    assert_eq!(named("a\\u{202e}b")?, "a\\u{202e}b");
    Ok(())
}


#[test]
fn forged_mark_is_redigested() -> TestResult {
    let forged = format!("host{}{}]", ENTITY_CUT_OPEN, "0".repeat(ENTITY_DIGEST_HEX));
    assert!(forged.chars().count() <= MAX_ENTITY_CHARS);
    let text = named(&forged)?;
    assert_eq!(text, digest_form(&forged, &forged));
    assert_ne!(text, forged);
    let honest = named(&"h".repeat(MAX_ENTITY_CHARS + 1))?;
    assert_ne!(named(&honest)?, honest);
    assert_eq!(named(&honest)?, digest_form(&honest, &honest));
    Ok(())
}


#[test]
fn normaliser_cut_goes_to_digest_form() -> TestResult {
    let cut = clean_identity(&"c".repeat(NORMALISER_CUT_SOURCE));
    assert!(cut.ends_with("[cut, 300 chars]"));
    let text = named(&cut)?;
    assert_eq!(text, digest_form(&cut, &cut));
    assert!(text.contains(ENTITY_CUT_OPEN));
    assert_eq!(text.chars().count(), MAX_ENTITY_CHARS);
    Ok(())
}


#[test]
fn is_entity_text_matches_outputs() -> TestResult {
    let long = CJK.repeat(NORMALISER_CUT_SOURCE);
    let sources = ["alice", "a ", "x\u{202e}", long.as_str(), "CORP\\u{5c}a", "a\u{a0}"];
    sources.iter().try_for_each(|source| -> TestResult {
        assert!(is_entity_text(&named(source)?), "{source:?}");
        Ok(())
    })?;
    assert!(is_entity_text(&CJK.repeat(MAX_ENTITY_CHARS)));
    assert!(!is_entity_text(&CJK.repeat(MAX_ENTITY_CHARS + 1)));
    ["x\u{202e}", "a ", "a\u{fe0f}", "a\u{3164}", "a\u{a0}", "a\u{0}", "a \u{fffd}b\t"]
        .iter()
        .for_each(|text| {
            assert!(!is_entity_text(text), "{text:?}");
        });
    assert!(is_entity_text("a\u{fffd}"));
    assert!(is_entity_text("a b\\c"));
    Ok(())
}


#[test]
fn source_scan_is_bounded() -> TestResult {
    let huge = "a".repeat(MAX_ENTITY_SOURCE_CHARS * HUGE_FACTOR);
    assert_eq!(source_chars(&huge).len(), MAX_ENTITY_SOURCE_CHARS + 1);
    assert_eq!(source_chars("ab").len(), SHORT_SOURCE_CHARS);
    Ok(())
}
