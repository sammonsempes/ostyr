use crate::correlation::invalid;
use crate::error::CorrelationError;
use crate::field::{field_texts, MILLIS_PER_SECOND, VALUE_SEPARATOR};
use crate::window::DedupeSpec;
use alerts::id::absorb;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;


pub const MAX_DEDUPE_KEY_FIELDS: usize = 4;


pub const MAX_DEDUPE_WINDOW_SECONDS: i64 = 86_400;


pub const DEDUPE_FIELD: &str = "dedupe";


#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawDedupe {
    pub key: Vec<String>,
    pub window_seconds: i64,
}


/// A parsed `dedupe` block: the key fields in declared order and the fold window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DedupeRule {
    pub key: Vec<String>,
    pub window_ms: i64,
}


/// Checks the grammar of a `dedupe` block against the rule's `group-by`; every refusal names the rule and the field, never a value.
pub fn parse_dedupe(rule: &str, raw: Option<&RawDedupe>, group_by: &[String]) -> Result<Option<DedupeRule>, CorrelationError> {
    raw.map(|dedupe| {
        let distinct: BTreeSet<&String> = dedupe.key.iter().collect();
        if dedupe.key.is_empty() || dedupe.key.len() > MAX_DEDUPE_KEY_FIELDS {
            Err(invalid(
                rule,
                "dedupe.key",
                "needs between 1 and the maximum number of fields".to_string(),
            ))
        } else if distinct.len() != dedupe.key.len() {
            Err(invalid(rule, "dedupe.key", "names a field twice".to_string()))
        } else if dedupe.key.iter().any(|field| !group_by.contains(field)) {
            Err(invalid(rule, "dedupe.key", "names a field that is not in group-by".to_string()))
        } else if dedupe.window_seconds < 1 || dedupe.window_seconds > MAX_DEDUPE_WINDOW_SECONDS {
            Err(invalid(rule, "dedupe.window_seconds", "is outside the allowed range".to_string()))
        } else {
            Ok(DedupeRule {
                key: dedupe.key.clone(),
                window_ms: dedupe.window_seconds * MILLIS_PER_SECOND,
            })
        }
    })
    .transpose()
}


/// Lower-case hex SHA-256 over the key fields' own texts in the event, in declared order, each length-prefixed: 64 characters whatever the input.
pub fn dedupe_spec(rule: &DedupeRule, event: &Value) -> DedupeSpec {
    let mut hasher = Sha256::new();
    rule.key
        .iter()
        .filter_map(|field| field_texts(event, field))
        .for_each(|texts| absorb(&mut hasher, &texts.join(VALUE_SEPARATOR)));
    DedupeSpec {
        key: format!("{:x}", hasher.finalize()),
        window_ms: rule.window_ms,
    }
}
