use serde_json::{json, Value};
use siem_ingest::clickhouse::{flatten_counted, flatten_event, key_fits, MAX_FLAT_KEY_BYTES};
use siem_ingest::parse::check_message;
use siem_schema::schema::default_columns;
use std::error::Error;


const MAX_MESSAGE: usize = 1_048_576;


const LEAVES: usize = 20_000;


const LONG_KEY_BYTES: usize = 300_000;


const WIDE_KEY_BYTES: usize = 100;


const WIDE_LEAVES: usize = 5_000;


const NEAR_PREFIX_BYTES: usize = 30;


const NEAR_LEAVES: usize = 1_000;


const ENVELOPE_KEY_BYTES: usize = 64;


const PREFIX_AND_DOT: usize = 2;


const SKIPPED_KEYS: usize = 2;


const ENVELOPE_PREFIX: &str = r#"{"@timestamp":"2026-01-01T00:00:00Z","ecs":{"version":"8.11"},"event":{"kind":"event"},"#;


fn with_envelope(extra: &str) -> String {
    format!("{ENVELOPE_PREFIX}{extra}}}")
}


fn leaves(count: usize) -> String {
    (0..count).map(|index| format!(r#""{index}":0"#)).collect::<Vec<_>>().join(",")
}


fn nested(name: &str) -> Value {
    name.rsplit('.').fold(json!(1), |inner, segment| json!({ segment: inner }))
}


#[test]
fn one_long_key_over_many_leaves_allocates_no_key() -> Result<(), Box<dyn Error>> {
    let key = "A".repeat(LONG_KEY_BYTES);
    let text = with_envelope(&format!(r#""{key}":{{{}}}"#, leaves(LEAVES)));
    assert!(check_message(text.as_bytes(), MAX_MESSAGE).is_ok());
    let state = flatten_counted(text.as_bytes())?;
    assert_eq!(state.skipped, 1);
    assert!(state.key_bytes <= ENVELOPE_KEY_BYTES);
    assert!(state.flat.contains_key("event.kind"));
    Ok(())
}


#[test]
fn key_bytes_stay_linear_for_many_long_leaf_keys_and_a_long_prefix() -> Result<(), Box<dyn Error>> {
    let wide = (0..WIDE_LEAVES)
        .map(|index| format!(r#""{}{index}":0"#, "k".repeat(WIDE_KEY_BYTES)))
        .collect::<Vec<_>>()
        .join(",");
    let wide_state = flatten_counted(with_envelope(&format!(r#""a":{{{wide}}}"#)).as_bytes())?;
    assert_eq!(wide_state.skipped, WIDE_LEAVES);
    assert!(wide_state.key_bytes <= ENVELOPE_KEY_BYTES);
    let near = format!(r#""{}":{{{}}}"#, "p".repeat(NEAR_PREFIX_BYTES), leaves(NEAR_LEAVES));
    let near_state = flatten_counted(with_envelope(&near).as_bytes())?;
    assert_eq!(near_state.skipped, 0);
    assert!(near_state.key_bytes <= ENVELOPE_KEY_BYTES + MAX_FLAT_KEY_BYTES * NEAR_LEAVES);
    Ok(())
}


#[test]
fn a_key_exactly_at_the_limit_is_kept_and_one_byte_more_is_skipped() -> Result<(), Box<dyn Error>> {
    let at_limit = "a".repeat(MAX_FLAT_KEY_BYTES);
    let over = "a".repeat(MAX_FLAT_KEY_BYTES + 1);
    let nested_at = "b".repeat(MAX_FLAT_KEY_BYTES - PREFIX_AND_DOT);
    let nested_over = "b".repeat(MAX_FLAT_KEY_BYTES - PREFIX_AND_DOT + 1);
    let text = with_envelope(&format!(r#""{at_limit}":1,"{over}":2,"x":{{"{nested_at}":1}},"y":{{"{nested_over}":0}}"#));
    let state = flatten_counted(text.as_bytes())?;
    assert!(state.flat.contains_key(&at_limit));
    assert!(!state.flat.contains_key(&over));
    assert_eq!(state.flat.get(&format!("x.{nested_at}")), Some(&json!(1)));
    assert_eq!(state.skipped, SKIPPED_KEYS);
    assert!(key_fits("", &at_limit));
    assert!(!key_fits("", &over));
    assert!(key_fits("a", &nested_at));
    assert!(!key_fits("a", &nested_over));
    Ok(())
}


#[test]
fn the_limit_is_the_longest_column_name_and_every_column_round_trips() -> Result<(), Box<dyn Error>> {
    let columns = default_columns();
    assert_eq!(columns.iter().map(|column| column.name.len()).max(), Some(MAX_FLAT_KEY_BYTES));
    for column in &columns {
        let flat = flatten_event(nested(&column.name).to_string().as_bytes())?;
        assert_eq!(flat.get(&column.name), Some(&json!(1)), "{}", column.name);
    }
    Ok(())
}
