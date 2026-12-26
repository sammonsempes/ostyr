//! Every bound at its limit and one above, every refused form, and no text of the file in an error.

use crate::common::{entry, table, FILE};
use crate::types::TestResult;
use alert_meanings::check::{check_key, check_text, has_letter};
use alert_meanings::limits::{
    BAD_VERSION, INVALID_SYNTAX, INVISIBLE, LISTED_TWICE, MAX_ACTION_CHARS, MAX_ENTRIES, MAX_FILE_BYTES, MAX_MEANING_CHARS, MAX_RULE_ID_CHARS,
    MAX_TITLE_CHARS, MIN_FAMILY_CHARS, NO_LETTER, NUL_BYTE, ONE_KEY, TITLE_REFUSED, TITLE_REQUIRED,
};
use alert_meanings::load::{load_meanings, parse_meanings};
use alert_meanings::model::Meanings;
use core_config::error::ConfigError;
use core_config::strict::{ANCHORS_REFUSED, BLOCKS_REFUSED, ESCAPES_REFUSED, FLOW_REFUSED, TAGS_REFUSED};
use std::error::Error;
use std::fmt::Write as _;
use std::iter::successors;


const MARKER: &str = "zqmarkerqz";


/// File bytes, entries, then title, meaning and action: a bound tested at its own value alone could grow without a failure.
const DECIDED_BOUNDS: (u64, usize, usize, usize, usize) = (131_072, 512, 100, 160, 180);


#[cfg(unix)]
const FIFO_MODE: u32 = 0o600;


const DEEP: usize = 10_000;


const MANY: usize = 30_000;


const MANY_SOURCES: usize = 16;


fn refusal(text: &str) -> String {
    parse_meanings(text, FILE).map_or_else(|error| error.to_string(), |_| "accepted".to_owned())
}


fn named(reason: &str) -> String {
    format!("watched file `{FILE}` refused: {reason}")
}


/// The table of one entry in which `from` is replaced by `to`.
fn changed(from: &str, to: &str) -> Result<String, String> {
    let text = table(&[entry("rule: a.b")]);
    if text.contains(from) {
        Ok(text.replacen(from, to, 1))
    } else {
        Err(format!("the sample does not hold {from}"))
    }
}


#[test]
fn each_text_is_bounded_and_the_refusal_names_the_entry_and_the_field() -> TestResult {
    let fields = [
        ("\"Title of rule a.b\"", MAX_TITLE_CHARS, "en.title"),
        ("\"Meaning\"", MAX_MEANING_CHARS, "en.meaning"),
        ("\"Action\"", MAX_ACTION_CHARS, "en.action"),
        ("\"Titre\"", MAX_TITLE_CHARS, "fr.title"),
        ("\"Sens\"", MAX_MEANING_CHARS, "fr.meaning"),
        ("\"Geste\"", MAX_ACTION_CHARS, "fr.action"),
    ];
    for (sample, max, field) in fields {
        let expected = named(&format!("entries[0]: {field}: must be 1 to {max} characters"));
        assert_eq!(refusal(&changed(sample, &format!("\"{}\"", "é".repeat(max)))?), "accepted", "{field}");
        assert_eq!(refusal(&changed(sample, &format!("\"{}\"", "é".repeat(max + 1)))?), expected);
        assert_eq!(refusal(&changed(sample, "\"\"")?), expected);
        for hidden in ["a\u{202e}b", "a\u{3164}b", "a\u{85}b", "a\tb", "a\u{2028}b", "a\n\n        b"] {
            assert_eq!(
                refusal(&changed(sample, &format!("\"{hidden}\""))?),
                named(&format!("entries[0]: {field}: {INVISIBLE}")),
                "{hidden:?}"
            );
        }
        assert_eq!(refusal(&changed(sample, "\"a\u{1b}b\"")?), named(INVALID_SYNTAX));
        for blank in ["   ", "12", "...", "\u{a0}", "½"] {
            assert_eq!(
                refusal(&changed(sample, &format!("\"{blank}\""))?),
                named(&format!("entries[0]: {field}: {NO_LETTER}")),
                "{blank:?}"
            );
        }
    }
    Ok(())
}


#[test]
fn an_escape_character_is_refused_by_the_check_too_and_a_wide_space_is_welcome() -> TestResult {
    assert_eq!(check_text("a\u{1b}b", MAX_TITLE_CHARS), Err(INVISIBLE.to_owned()));
    assert_eq!(refusal(&changed("\"Meaning\"", "\"«\u{a0}un\u{202f}!\u{a0}»\"")?), "accepted");
    Ok(())
}


#[test]
fn a_letter_is_a_letter_of_any_alphabet_and_never_a_number() -> TestResult {
    assert!(["a", "É", "文", "1a"].iter().all(|text| has_letter(text)));
    assert!(["", "1", "Ⅷ", "²", "!", "\u{301}"].iter().all(|text| !has_letter(text)));
    Ok(())
}


#[test]
fn the_key_follows_the_alerts_store() -> TestResult {
    assert_eq!(MAX_RULE_ID_CHARS, alerts::store::MAX_RULE_ID_CHARS);
    for key in ["rule", "family"] {
        let expected = named(&format!("entries[0]: {key}: must be 1 to {MAX_RULE_ID_CHARS} characters"));
        let full = changed("rule: a.b", &format!("{key}: {}", "é".repeat(MAX_RULE_ID_CHARS)))?;
        assert_eq!(refusal(&full), "accepted");
        let over = changed("rule: a.b", &format!("{key}: {}", "x".repeat(MAX_RULE_ID_CHARS + 1)))?;
        assert_eq!(refusal(&over), expected);
        assert_eq!(refusal(&changed("rule: a.b", &format!("{key}: \"\""))?), expected);
        for hidden in ["a.b\u{200b}", "\u{3164}a.b", "a\u{202e}.b"] {
            assert_eq!(
                refusal(&changed("rule: a.b", &format!("{key}: \"{hidden}\""))?),
                named(&format!("entries[0]: {key}: {INVISIBLE}")),
                "{hidden:?}"
            );
        }
    }
    assert_eq!(check_key("a\0b"), Err(NUL_BYTE.to_owned()));
    assert_eq!(check_key("retro:a b"), Ok(()));
    Ok(())
}


#[test]
fn a_family_has_three_characters_and_a_rule_may_have_one() -> TestResult {
    let short = named(&format!("entries[0]: family: must be at least {MIN_FAMILY_CHARS} characters"));
    assert_eq!(refusal(&changed("rule: a.b", "family: ab")?), short);
    assert_eq!(refusal(&changed("rule: a.b", "family: éé.")?), "accepted");
    assert_eq!(refusal(&changed("rule: a.b", "rule: a")?), "accepted");
    Ok(())
}


#[test]
fn an_entry_has_exactly_one_key_and_a_key_is_listed_once() -> TestResult {
    let one_key = named(&format!("entries[0]: {ONE_KEY}"));
    assert_eq!(refusal(&changed("rule: a.b\n", "rule: a.b\n    family: a.b\n")?), one_key);
    assert_eq!(refusal(&changed("rule: a.b\n    keep_title: false", "keep_title: false")?), one_key);
    let twice = named(&format!("entries[2]: {LISTED_TWICE}"));
    assert_eq!(refusal(&table(&["rule: a.", "rule: b", "rule: a."].map(entry))), twice);
    assert_eq!(refusal(&table(&["family: a.b", "rule: b", "family: a.b"].map(entry))), twice);
    assert_eq!(refusal(&table(&["family: a.b", "rule: a.b"].map(entry))), "accepted");
    Ok(())
}


#[test]
fn a_title_is_required_or_refused_by_keep_title() -> TestResult {
    let kept = changed("keep_title: false", "keep_title: true")?;
    assert_eq!(refusal(&kept), named(&format!("entries[0]: en.title: {TITLE_REFUSED}")));
    let without_english = kept.replace("      title: \"Title of rule a.b\"\n", "");
    assert_eq!(refusal(&without_english), named(&format!("entries[0]: fr.title: {TITLE_REFUSED}")));
    let without = without_english.replace("      title: \"Titre\"\n", "");
    assert_eq!(refusal(&without), "accepted");
    let asked = without.replace("keep_title: true", "keep_title: false");
    assert_eq!(refusal(&asked), named(&format!("entries[0]: en.title: {TITLE_REQUIRED}")));
    Ok(())
}


#[test]
fn a_missing_part_an_unknown_key_and_another_version_are_refused() -> TestResult {
    let french = "    fr:\n      title: \"Titre\"\n      meaning: \"Sens\"\n      action: \"Geste\"\n";
    let refused = [
        changed(french, "")?,
        changed("    keep_title: false\n", "")?,
        changed("      meaning: \"Sens\"\n", "")?,
        changed("      action: \"Action\"\n", "")?,
        changed("    keep_title: false\n", &format!("    keep_title: false\n    {MARKER}: 1\n"))?,
        changed("      meaning: \"Sens\"\n", &format!("      meaning: \"Sens\"\n      {MARKER}: a\n"))?,
        changed("version: 1\n", &format!("version: 1\n{MARKER}: 1\n"))?,
        changed("version: 1\n", "")?,
        changed("    keep_title: false\n", "    keep_title: false\n    keep_title: false\n")?,
    ];
    for text in refused {
        let outcome = parse_meanings(&text, FILE);
        assert!(matches!(outcome, Err(ConfigError::Parse { .. })), "{text}\n{outcome:?}");
    }
    assert_eq!(refusal(&changed("version: 1", "version: 2")?), named(BAD_VERSION));
    assert_eq!(
        parse_meanings("version: 1\nentries: []\n", FILE)
            .map(|_| ())
            .map_err(|error| error.to_string()),
        Err(named(FLOW_REFUSED))
    );
    Ok(())
}


#[test]
fn a_hidden_feature_of_yaml_is_refused_and_the_entry_named() -> TestResult {
    let refused = [
        ("!!str \"Sens\"", TAGS_REFUSED),
        ("&mark \"Sens\"", ANCHORS_REFUSED),
        ("\"\\u0041\"", ESCAPES_REFUSED),
        ("|\n        Sens", BLOCKS_REFUSED),
        ("[Sens]", FLOW_REFUSED),
    ];
    for (written, reason) in refused {
        assert_eq!(
            refusal(&changed("\"Sens\"", written)?),
            named(&format!("entries[0]: {reason}")),
            "{written}"
        );
    }
    let aliased = changed("\"Titre\"", "&mark \"Titre\"")?.replace("\"Sens\"", "*mark");
    assert_eq!(refusal(&aliased), named(&format!("entries[0]: {ANCHORS_REFUSED}")));
    assert_eq!(refusal(&changed("\"Sens\"", "*mark")?), named(INVALID_SYNTAX));
    let merged = changed("      title: \"Titre\"\n", "      <<: x\n")?;
    assert_eq!(refusal(&merged), named(&format!("entries[0]: {ANCHORS_REFUSED}")));
    Ok(())
}


#[test]
fn the_entries_are_counted_before_any_typed_value_is_built() -> TestResult {
    let full: Vec<String> = (0..MAX_ENTRIES).map(|index| format!("rule: r{index}")).map(|key| entry(&key)).collect();
    assert_eq!(parse_meanings(&table(&full), FILE)?.entries.len(), MAX_ENTRIES);
    let over = named(&format!("entries must hold at most {MAX_ENTRIES} entries"));
    let one_more: Vec<String> = full.iter().cloned().chain([entry("rule: last")]).collect();
    assert_eq!(refusal(&table(&one_more)), over);
    let untyped = format!("entries:\n{}version: 1\n", "- a\n".repeat(MANY));
    assert_eq!(refusal(&untyped), over);
    Ok(())
}


#[test]
fn a_deep_nesting_is_refused() -> TestResult {
    let flow = format!("version: 1\nentries: {}", "[".repeat(DEEP));
    assert_eq!(refusal(&flow), named(FLOW_REFUSED));
    let block = format!("version: 1\nentries:\n  {}a\n", "- ".repeat(DEEP));
    assert_eq!(refusal(&block), named(INVALID_SYNTAX));
    Ok(())
}


#[test]
fn the_bounds_have_their_decided_values() -> TestResult {
    let bounds = (MAX_FILE_BYTES, MAX_ENTRIES, MAX_TITLE_CHARS, MAX_MEANING_CHARS, MAX_ACTION_CHARS);
    assert_eq!(bounds, DECIDED_BOUNDS);
    Ok(())
}


#[test]
fn the_file_is_read_up_to_its_bound() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join(FILE);
    let text = table(&[entry("rule: a.b")]);
    let limit = usize::try_from(MAX_FILE_BYTES)?;
    let padded = format!("{text}{}", "\n".repeat(limit - text.len()));
    std::fs::write(&path, &padded)?;
    assert_eq!(load_meanings(&path)?.entries.len(), 1);
    std::fs::write(&path, format!("{padded}\n"))?;
    let refused = load_meanings(&path);
    assert!(matches!(refused, Err(ConfigError::TooLarge { max: MAX_FILE_BYTES, .. })), "{refused:?}");
    std::fs::write(&path, b"\xff\xfe")?;
    assert!(matches!(load_meanings(&path), Err(ConfigError::NotUtf8 { .. })));
    assert!(matches!(load_meanings(&directory.path().join("absent")), Err(ConfigError::Io { .. })));
    Ok(())
}


#[cfg(unix)]
#[test]
fn a_link_a_fifo_and_a_directory_are_refused_without_a_wait() -> TestResult {
    let directory = tempfile::tempdir()?;
    let target = directory.path().join(FILE);
    std::fs::write(&target, table(&[entry("rule: a.b")]))?;
    let link = directory.path().join("link");
    std::os::unix::fs::symlink(&target, &link)?;
    let fifo = directory.path().join("fifo");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(FIFO_MODE),
        0,
    )?;
    assert_eq!(load_meanings(&target)?.entries.len(), 1);
    for path in [link.as_path(), fifo.as_path(), directory.path()] {
        let refused = load_meanings(path);
        assert!(matches!(refused, Err(ConfigError::WatchedFile { .. })), "{refused:?}");
    }
    Ok(())
}


/// `Display`, `Debug` and every source of an error, one after the other.
fn everything(error: &ConfigError) -> Result<String, std::fmt::Error> {
    let first: &dyn Error = error;
    successors(Some(first), |current: &&dyn Error| Error::source(*current))
        .take(MANY_SOURCES)
        .try_fold(String::new(), |mut text, current| {
            write!(text, "{current} {current:?} ")?;
            Ok(text)
        })
}


#[test]
fn no_error_holds_a_text_of_the_file() -> TestResult {
    let long = format!("\"{}\"", MARKER.repeat(MAX_ACTION_CHARS));
    let refused = [
        changed("\"Sens\"", &long)?,
        changed("\"Sens\"", &format!("\"{MARKER}\u{202e}\""))?,
        changed("\"Sens\"", &format!("!{MARKER} a"))?,
        changed("\"Sens\"", &format!("*{MARKER}"))?,
        changed("\"Sens\"", &format!("&{MARKER} a"))?,
        changed("\"Sens\"", &format!("\n        - {MARKER}"))?,
        changed("\"Sens\"", &format!("\n        {MARKER}: {MARKER}"))?,
        changed("\"Sens\"", &format!("\"{MARKER}"))?,
        changed("keep_title: false", &format!("keep_title: {MARKER}"))?,
        changed("version: 1", &format!("version: {MARKER}"))?,
        changed("    keep_title", &format!("    {MARKER}: {MARKER}\n    keep_title"))?,
        changed("rule: a.b", &format!("rule: {}", MARKER.repeat(MAX_RULE_ID_CHARS)))?,
        table(&[entry(&format!("rule: {MARKER}")), entry(&format!("rule: {MARKER}"))]),
        format!("{MARKER}: [{MARKER}"),
        MARKER.to_owned(),
    ];
    for text in refused {
        let error = parse_meanings(&text, FILE).err().ok_or_else(|| format!("accepted: {text}"))?;
        let shown = everything(&error)?;
        assert!(!shown.contains(MARKER), "{shown}");
    }
    Ok(())
}


#[test]
fn a_link_a_mention_and_markup_load_as_they_are() -> TestResult {
    let raw = "<b>@everyone</b> [a](https://b) <t:0:f>";
    let meanings: Meanings = parse_meanings(&changed("\"Sens\"", &format!("\"{raw}\""))?, FILE)?;
    assert_eq!(meanings.entries.first().map(|found| found.fr.meaning.as_str()), Some(raw));
    Ok(())
}
