//! From a rule id to its words.

use crate::model::{Entry, Language, Meanings, Words};


/// The entry of the whole id, else the one of the longest family the id starts with, else nothing; compared byte for byte.
pub fn entry_of<'table>(meanings: &'table Meanings, rule_id: &str) -> Option<&'table Entry> {
    let whole = meanings.entries.iter().find(|entry| entry.rule.as_deref() == Some(rule_id));
    whole.or_else(|| {
        meanings
            .entries
            .iter()
            .filter_map(|entry| entry.family.as_deref().map(|family| (family, entry)))
            .filter(|(family, _entry)| rule_id.starts_with(family))
            .max_by_key(|(family, _entry)| family.len())
            .map(|(_family, entry)| entry)
    })
}


pub fn words_of(entry: &Entry, language: Language) -> &Words {
    match language {
        Language::English => &entry.en,
        Language::French => &entry.fr,
    }
}
