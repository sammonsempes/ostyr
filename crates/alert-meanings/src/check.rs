//! The checks of one table: a refusal names the entry's number and the field, never the text.

use crate::limits::{
    BAD_VERSION, INVISIBLE, LISTED_TWICE, MAX_ACTION_CHARS, MAX_MEANING_CHARS, MAX_RULE_ID_CHARS, MAX_TITLE_CHARS, MIN_FAMILY_CHARS, NO_LETTER,
    NUL_BYTE, ONE_KEY, TITLE_REFUSED, TITLE_REQUIRED, VERSION,
};
use crate::model::{Document, Entry, Words};
use std::collections::BTreeSet;
use visible_text::{is_invisible, is_letter_or_number};


pub fn has_letter(text: &str) -> bool {
    text.chars().any(|character| is_letter_or_number(character) && !character.is_numeric())
}


pub fn check_length(text: &str, max: usize) -> Result<(), String> {
    (1..=max)
        .contains(&text.chars().count())
        .then_some(())
        .ok_or_else(|| format!("must be 1 to {max} characters"))
}


/// The grammar of a rule id in the alerts store, 1 to `MAX_RULE_ID_CHARS` characters and no NUL, without the characters that nobody can see in the file.
pub fn check_key(text: &str) -> Result<(), String> {
    check_length(text, MAX_RULE_ID_CHARS)?;
    if text.contains('\0') {
        Err(NUL_BYTE.to_owned())
    } else if text.chars().any(is_invisible) {
        Err(INVISIBLE.to_owned())
    } else {
        Ok(())
    }
}


pub fn check_family(text: &str) -> Result<(), String> {
    check_key(text)?;
    if text.chars().count() < MIN_FAMILY_CHARS {
        Err(format!("must be at least {MIN_FAMILY_CHARS} characters"))
    } else {
        Ok(())
    }
}


pub fn check_text(text: &str, max: usize) -> Result<(), String> {
    check_length(text, max)?;
    if text.chars().any(is_invisible) {
        Err(INVISIBLE.to_owned())
    } else if has_letter(text) {
        Ok(())
    } else {
        Err(NO_LETTER.to_owned())
    }
}


/// A kept title takes the place of the entry's own, which nobody would ever see.
pub fn check_title(title: Option<&str>, keep_title: bool) -> Result<(), String> {
    match (title, keep_title) {
        (Some(text), false) => check_text(text, MAX_TITLE_CHARS),
        (None, true) => Ok(()),
        (Some(_), true) => Err(TITLE_REFUSED.to_owned()),
        (None, false) => Err(TITLE_REQUIRED.to_owned()),
    }
}


pub fn check_words(words: &Words, language: &str, keep_title: bool) -> Result<(), String> {
    check_title(words.title.as_deref(), keep_title).map_err(|reason| format!("{language}.title: {reason}"))?;
    check_text(&words.meaning, MAX_MEANING_CHARS).map_err(|reason| format!("{language}.meaning: {reason}"))?;
    check_text(&words.action, MAX_ACTION_CHARS).map_err(|reason| format!("{language}.action: {reason}"))
}


pub fn check_entry(entry: &Entry) -> Result<(), String> {
    match (entry.rule.as_deref(), entry.family.as_deref()) {
        (Some(rule), None) => check_key(rule).map_err(|reason| format!("rule: {reason}")),
        (None, Some(family)) => check_family(family).map_err(|reason| format!("family: {reason}")),
        _ => Err(ONE_KEY.to_owned()),
    }?;
    check_words(&entry.en, "en", entry.keep_title)?;
    check_words(&entry.fr, "fr", entry.keep_title)
}


/// The reason the table is refused for, if any: the version, then each entry in order, then a `rule` or a `family` listed twice.
pub fn check_document(document: &Document) -> Result<(), String> {
    if document.version != VERSION {
        Err(BAD_VERSION.to_owned())
    } else {
        let mut entries = document.entries.iter().enumerate();
        entries.try_for_each(|(index, entry)| check_entry(entry).map_err(|reason| format!("entries[{index}]: {reason}")))?;
        let mut seen = BTreeSet::new();
        document
            .entries
            .iter()
            .position(|entry| !seen.insert((entry.rule.as_deref(), entry.family.as_deref())))
            .map_or(Ok(()), |index| Err(format!("entries[{index}]: {LISTED_TWICE}")))
    }
}
