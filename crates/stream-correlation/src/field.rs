use crate::error::CorrelationError;
use serde_json::Value;
use sha2::{Digest, Sha256};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;


pub const TIMESTAMP_FIELD: &str = "@timestamp";


pub const MILLIS_PER_SECOND: i64 = 1000;


pub const GROUP_SEPARATOR: &str = "\u{1f}";


pub const HOST_FIELD: &str = "host.name";


pub const HOST_IP_FIELD: &str = "host.ip";


pub const USER_FIELD: &str = "user.name";


pub const VALUE_SEPARATOR: &str = ",";


/// The longest text a window keeps whole: the alert store refuses a longer entity, so it refuses the cut form like its source.
pub const MAX_HIT_TEXT_CHARS: usize = 1_024;


/// Finds a dotted ECS path in a nested event, or the flat key with dots when the event is not nested; JSON `null` counts as absent.
pub fn lookup<'a>(event: &'a Value, path: &str) -> Option<&'a Value> {
    let nested = path.split('.').try_fold(event, |current, key| current.get(key));
    nested.or_else(|| event.get(path)).filter(|value| !value.is_null())
}


pub fn scalar_text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        _ => None,
    }
}


/// The scalar texts of a field (an array gives one text per scalar element); `None` when the field is absent.
pub fn field_texts(event: &Value, path: &str) -> Option<Vec<String>> {
    lookup(event, path).map(|value| match value {
        Value::Array(items) => items.iter().filter_map(scalar_text).collect(),
        single => scalar_text(single).into_iter().collect(),
    })
}


/// Event time in milliseconds since the epoch, from the RFC 3339 `@timestamp`.
pub fn event_time_ms(event: &Value) -> Result<i64, CorrelationError> {
    let text = event
        .get(TIMESTAMP_FIELD)
        .and_then(Value::as_str)
        .ok_or(CorrelationError::MissingTimestamp)?;
    let parsed = OffsetDateTime::parse(text, &Rfc3339).map_err(|source| CorrelationError::BadTimestamp {
        value: text.to_string(),
        source,
    })?;
    Ok(parsed.unix_timestamp() * MILLIS_PER_SECOND + i64::from(parsed.millisecond()))
}


pub fn is_over_bound(text: &str) -> bool {
    text.chars().nth(MAX_HIT_TEXT_CHARS).is_some()
}


/// A text as a window keeps it: over the bound, its start and the digest of all of it, still over the bound. Never apply it to a saved text.
pub fn bounded_text(text: String) -> String {
    if is_over_bound(&text) {
        let kept: String = text.chars().take(MAX_HIT_TEXT_CHARS).collect();
        format!("{kept}[cut sha256:{:x}]", Sha256::digest(text.as_bytes()))
    } else {
        text
    }
}


/// The bounded value of every `group-by` field, `None` when the event lacks one of them; joined with `GROUP_SEPARATOR` they are the key.
pub fn group_values(event: &Value, fields: &[String]) -> Option<Vec<String>> {
    fields
        .iter()
        .map(|field| field_texts(event, field).map(|texts| bounded_text(texts.join(VALUE_SEPARATOR))))
        .collect()
}


/// A scalar, non-empty text of a field, as received; `None` for an absent, empty or non-scalar value.
pub fn entity_text(event: &Value, path: &str) -> Option<String> {
    lookup(event, path).and_then(scalar_text).filter(|text| !text.is_empty())
}
