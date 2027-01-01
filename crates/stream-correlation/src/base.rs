use crate::condition::{evaluate, to_steps, Step};
use crate::error::{redacted, CorrelationError};
use crate::field::field_texts;
use crate::level::{check_title, parse_level, Level, DEFAULT_LEVEL};
use crate::pack::shown_id;
use crate::selection::{compile_selection, selection_matches};
use crate::types::{Selection, SelectionResults};
use serde_json::Value;
use sigma_sql::condition::{compile_condition, tokenize};
use sigma_sql::error::SigmaError;
use sigma_sql::mapping::FieldMapping;
use sigma_sql::rule::{parse_rule, Rule};
use sigma_sql::types::{FieldTable, SelectionSql};
use std::collections::BTreeMap;


pub const CATEGORY_FIELD: &str = "event.category";


pub const PROVIDER_FIELD: &str = "event.provider";


pub const OS_FIELD: &str = "host.os.type";


pub const UNTITLED: &str = "untitled";


pub const VALIDATION_STUB: &str = "x";


/// A single-event Sigma rule compiled for in-memory evaluation.
#[derive(Debug, Clone)]
pub struct BaseRule {
    pub title: String,
    pub id: Option<String>,
    pub name: Option<String>,
    pub level: Level,
    pub source: String,
    pub event_category: Option<String>,
    pub provider: Option<String>,
    pub os: Option<String>,
    pub selections: BTreeMap<String, Selection>,
    pub steps: Vec<Step>,
}


fn unsupported(rule: &Rule, construct: String) -> SigmaError {
    SigmaError::Unsupported {
        rule: rule.title.clone(),
        construct,
    }
}


fn os_filter(rule: &Rule, mapping: &FieldMapping) -> Result<Option<String>, SigmaError> {
    rule.logsource
        .product
        .as_deref()
        .map(|product| {
            mapping
                .products
                .get(product)
                .cloned()
                .ok_or_else(|| unsupported(rule, "logsource product".to_string()))
        })
        .transpose()
}


struct Source<'a> {
    label: &'a str,
    fields: &'a FieldTable,
    event_category: Option<String>,
    provider: Option<String>,
}


fn logsource<'a>(rule: &Rule, mapping: &'a FieldMapping) -> Result<Source<'a>, SigmaError> {
    match (rule.logsource.category.as_deref(), rule.logsource.service.as_deref()) {
        (Some(category), None) => mapping
            .categories
            .get_key_value(category)
            .map(|(label, found)| Source {
                label,
                fields: &found.fields,
                event_category: Some(found.event_category.clone()),
                provider: None,
            })
            .ok_or_else(|| unsupported(rule, "logsource category".to_string())),
        (None, Some(service)) => mapping
            .services
            .get_key_value(service)
            .map(|(label, found)| Source {
                label,
                fields: &found.fields,
                event_category: None,
                provider: Some(found.provider.clone()),
            })
            .ok_or_else(|| unsupported(rule, "logsource service".to_string())),
        (Some(_), Some(_)) => Err(unsupported(rule, "logsource with both category and service".to_string())),
        (None, None) => Err(unsupported(rule, "logsource without category or service".to_string())),
    }
}


/// The rule title of a parser error, before any title check, shown through `shown_id`.
pub fn shown_parse_rule(error: SigmaError) -> SigmaError {
    match error {
        SigmaError::Unsupported { rule, construct } => SigmaError::Unsupported {
            rule: shown_id(&rule),
            construct,
        },
        SigmaError::BadCondition { rule, reason } => SigmaError::BadCondition {
            rule: shown_id(&rule),
            reason,
        },
        other => other,
    }
}


/// Compiles the text of one Sigma rule; `name` is the rule's `name` key, which the SQL parser drops.
pub fn compile_base(text: &str, name: Option<String>, mapping: &FieldMapping) -> Result<BaseRule, CorrelationError> {
    let rule = parse_rule(text).map_err(|error| redacted(shown_parse_rule(error)))?;
    rule.id
        .iter()
        .chain(name.iter())
        .try_for_each(|identifier| check_title(UNTITLED, identifier))?;
    check_title(&rule.id.as_deref().map_or_else(|| UNTITLED.to_string(), shown_id), &rule.title)?;
    let level = parse_level(&rule.title, rule.level.as_deref())?.unwrap_or(DEFAULT_LEVEL);
    let source = logsource(&rule, mapping)?;
    let selections = rule
        .selections
        .iter()
        .map(|(key, value)| {
            compile_selection(&rule.title, source.label, source.fields, value)
                .map(|compiled| (key.clone(), compiled))
                .map_err(redacted)
        })
        .collect::<Result<BTreeMap<_, _>, _>>()?;
    let stubs: SelectionSql = selections.keys().map(|key| (key.clone(), VALIDATION_STUB.to_string())).collect();
    let tokens = tokenize(&rule.title, &rule.condition).map_err(redacted)?;
    compile_condition(&rule.title, &rule.condition, &stubs).map_err(redacted)?;
    let names: Vec<String> = selections.keys().cloned().collect();
    let steps = to_steps(&tokens, &names);
    Ok(BaseRule {
        os: os_filter(&rule, mapping)?,
        title: rule.title,
        id: rule.id,
        name,
        level,
        source: text.to_string(),
        event_category: source.event_category,
        provider: source.provider,
        selections,
        steps,
    })
}


fn has_value(event: &Value, path: &str, expected: &str) -> bool {
    field_texts(event, path).is_some_and(|texts| texts.iter().any(|text| text == expected))
}


/// True when the event is in the rule's logsource and its detection condition holds.
pub fn base_matches(rule: &BaseRule, event: &Value) -> bool {
    let in_logsource = rule
        .event_category
        .as_ref()
        .is_none_or(|category| has_value(event, CATEGORY_FIELD, category))
        && rule.provider.as_ref().is_none_or(|provider| has_value(event, PROVIDER_FIELD, provider))
        && rule.os.as_ref().is_none_or(|os| has_value(event, OS_FIELD, os));
    in_logsource && {
        let results: SelectionResults = rule
            .selections
            .iter()
            .map(|(key, selection)| (key.clone(), selection_matches(selection, event)))
            .collect();
        evaluate(&rule.steps, &results)
    }
}
