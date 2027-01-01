//! The whole id first, then the longest family, else nothing.

use crate::common::{entry, table, FILE};
use crate::types::TestResult;
use alert_meanings::load::parse_meanings;
use alert_meanings::lookup::{entry_of, words_of};
use alert_meanings::model::{Language, Meanings};


fn title<'table>(meanings: &'table Meanings, rule_id: &str) -> Option<&'table str> {
    entry_of(meanings, rule_id).and_then(|found| words_of(found, Language::English).title.as_deref())
}


#[test]
fn the_whole_id_wins_then_the_longest_family_then_nothing() -> TestResult {
    let keys = ["family: cmdb.", "family: cmdb.asset.", "family: cmd", "rule: cmdb.asset.gone"];
    let meanings = parse_meanings(&table(&keys.map(entry)), FILE)?;
    assert_eq!(title(&meanings, "cmdb.asset.gone"), Some("Title of rule cmdb.asset.gone"));
    assert_eq!(title(&meanings, "cmdb.asset.gone.twice"), Some("Title of family cmdb.asset."));
    assert_eq!(title(&meanings, "cmdb.asset.new"), Some("Title of family cmdb.asset."));
    assert_eq!(title(&meanings, "cmdb.other"), Some("Title of family cmdb."));
    assert_eq!(title(&meanings, "cmdx"), Some("Title of family cmd"));
    assert_eq!(title(&meanings, "cmx"), None);
    assert_eq!(title(&meanings, "x.cmdb."), None);
    assert_eq!(title(&meanings, "CMDB.other"), None);
    assert_eq!(title(&meanings, ""), None);
    Ok(())
}


#[test]
fn a_rule_is_never_read_as_a_family_and_an_empty_table_knows_nothing() -> TestResult {
    let meanings = parse_meanings(&table(&[entry("rule: cert")]), FILE)?;
    assert_eq!(title(&meanings, "cert.expiry"), None);
    assert_eq!(title(&Meanings::default(), "cert"), None);
    Ok(())
}


#[test]
fn each_language_gives_its_own_words() -> TestResult {
    let meanings = parse_meanings(&table(&[entry("rule: cert")]), FILE)?;
    let found = entry_of(&meanings, "cert").ok_or("no entry")?;
    assert_eq!(words_of(found, Language::English).action, "Action");
    assert_eq!(words_of(found, Language::French).action, "Geste");
    Ok(())
}
