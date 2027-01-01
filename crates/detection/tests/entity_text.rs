#[path = "entity_text/types.rs"]
mod types;


use alerts::entity::{entity_text, is_entity_text, EntityText, ENTITY_CUT_OPEN};
use detection::model::{AlertRecord, HOST_FIELD, USER_FIELD};
use detection::pg::{alert_of, entity_of};
use serde_json::Value;
use std::error::Error;
use stream_correlation::level::Level;
use types::TestResult;


const LIMIT: usize = 256;


const SOURCE_LIMIT: usize = 1_024;


const DIGEST_HEX: usize = 32;


fn record(host: Option<&str>, user: Option<&str>) -> AlertRecord {
    let group = [(HOST_FIELD, host), (USER_FIELD, user)]
        .into_iter()
        .filter_map(|(field, value)| value.map(|text| (field.to_owned(), text.to_owned())))
        .collect();
    AlertRecord {
        id: "unused".to_owned(),
        tenant: "a".to_owned(),
        rule_id: "rule".to_owned(),
        rule_title: "Rule".to_owned(),
        level: Level::Medium,
        group,
        first_ms: 0,
        last_ms: 1,
        event_ids: vec!["e1".to_owned()],
        dedupe: None,
        agent_id: None,
        subject: Default::default(),
    }
}


fn summary_of(record: &AlertRecord) -> Result<Value, Box<dyn Error>> {
    Ok(serde_json::from_str(&alert_of(record, 0)?.summary.text)?)
}


#[test]
fn a_literal_escape_text_stays_raw_and_differs_from_a_backslash() -> TestResult {
    let literal = entity_of(&record(Some("CORP\\u{5c}alice"), None), HOST_FIELD);
    let real = entity_of(&record(Some("CORP\\alice"), None), HOST_FIELD);
    assert_eq!(literal.as_deref(), Some("CORP\\u{5c}alice"));
    assert_eq!(real.as_deref(), Some("CORP\\alice"));
    Ok(())
}


#[test]
fn unsafe_blank_and_nul_characters_become_the_replacement() -> TestResult {
    let hostile = ["a\u{fe0f}b", "a\u{3164}b", "a\0b", "a\u{202e}b", "a\u{a0}b", "ab "];
    let stored: Vec<Option<String>> = hostile.iter().map(|text| entity_of(&record(Some(text), None), HOST_FIELD)).collect();
    let expected: Vec<Option<String>> = ["a\u{fffd}b", "a\u{fffd}b", "a\u{fffd}b", "a\u{fffd}b", "a\u{fffd}b", "ab\u{fffd}"]
        .iter()
        .map(|text| Some((*text).to_owned()))
        .collect();
    assert_eq!(stored, expected);
    assert!(stored.iter().flatten().all(|text| is_entity_text(text)));
    Ok(())
}


#[test]
fn the_producer_gives_exactly_the_shared_text() -> TestResult {
    let samples = ["host-1", "CORP\\alice", "a\u{202e}b", ""];
    samples.iter().try_for_each(|sample| -> TestResult {
        let alert = alert_of(&record(Some(sample), Some(sample)), 0)?;
        let shared = match entity_text(sample) {
            EntityText::Named(text) => Some(text),
            EntityText::Absent | EntityText::TooLong => None,
        };
        assert_eq!((alert.host_name, alert.user_name), (shared.clone(), shared));
        Ok(())
    })
}


#[test]
fn a_long_cjk_name_is_cut_with_a_digest_and_flagged() -> TestResult {
    let long = "\u{4e2d}".repeat(LIMIT + 1);
    let stored = entity_of(&record(Some(&long), None), HOST_FIELD).ok_or("none")?;
    assert_eq!(stored.chars().count(), LIMIT);
    assert!(stored.contains(ENTITY_CUT_OPEN));
    let summary = summary_of(&record(Some(&long), Some("u")))?;
    assert_eq!(summary.get("entity_host_cut"), Some(&Value::Bool(true)));
    assert_eq!(summary.get("entity_user_cut"), Some(&Value::Bool(false)));
    let exact = "\u{4e2d}".repeat(LIMIT);
    assert_eq!(entity_of(&record(Some(&exact), None), HOST_FIELD).as_deref(), Some(exact.as_str()));
    Ok(())
}


#[test]
fn a_forged_cut_mark_is_digested_again() -> TestResult {
    let forged = format!("host[cut sha256:{}]", "0".repeat(DIGEST_HEX));
    let stored = entity_of(&record(Some(&forged), None), HOST_FIELD).ok_or("none")?;
    assert_ne!(stored, forged);
    assert!(stored.contains(ENTITY_CUT_OPEN));
    assert_eq!(summary_of(&record(Some(&forged), None))?.get("entity_host_cut"), Some(&Value::Bool(true)));
    Ok(())
}


#[test]
fn a_source_over_the_limit_stores_no_entity_and_is_named() -> TestResult {
    let too_long = "h".repeat(SOURCE_LIMIT + 1);
    let alert = alert_of(&record(Some(&too_long), Some("u")), 0)?;
    assert_eq!((alert.host_name.as_deref(), alert.user_name.as_deref()), (None, Some("u")));
    let summary = summary_of(&record(Some(&too_long), None))?;
    assert_eq!(summary.get("entity_host_refused"), Some(&Value::String("too_long".to_owned())));
    assert_eq!(summary.get("entity_user_refused"), Some(&Value::Null));
    let at_limit = "h".repeat(SOURCE_LIMIT);
    assert!(entity_of(&record(Some(&at_limit), None), HOST_FIELD).is_some());
    let user_only = summary_of(&record(None, Some(&too_long)))?;
    assert_eq!(user_only.get("entity_user_refused"), Some(&Value::String("too_long".to_owned())));
    Ok(())
}
