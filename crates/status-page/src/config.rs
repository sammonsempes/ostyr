use crate::checks::{is_location, is_stored_check, MAX_LOCATIONS, MAX_RECOVER_AFTER, MAX_STATE_QUERIES, MAX_STATE_WINDOW_SECONDS};
use crate::error::StatusPageError;
use crate::model::{ComponentConfig, ComponentState, Limits, PageConfig, RuleConfig};
use crate::store::{check_marks, check_readable, is_refused};
use core_config::load::load_file;
use std::collections::BTreeSet;
use std::path::Path;


pub fn check_text(field: &'static str, text: &str, limit: usize) -> Result<(), StatusPageError> {
    if text.len() > limit {
        Err(StatusPageError::TextTooLong { field, limit })
    } else {
        Ok(())
    }
}


pub fn check_display_text(field: &'static str, text: &str, limit: usize) -> Result<(), StatusPageError> {
    check_text(field, text, limit)?;
    if text.chars().any(|character| is_refused(character, false)) || check_readable(field, text).is_err() || check_marks(field, text).is_err() {
        Err(StatusPageError::TextInvalid { field })
    } else {
        Ok(())
    }
}


pub fn check_count(what: &'static str, count: usize, limit: usize) -> Result<(), StatusPageError> {
    if count > limit {
        Err(StatusPageError::TooMany { what, limit })
    } else {
        Ok(())
    }
}


pub fn rule_error(component: &ComponentConfig, reason: &'static str) -> StatusPageError {
    StatusPageError::InvalidRule {
        service: component.service.clone(),
        reason,
    }
}


pub fn validate_rule(config: &PageConfig, component: &ComponentConfig, rule: &RuleConfig, limits: &Limits) -> Result<(), StatusPageError> {
    check_count("declared checks", config.checks.len(), limits.max_components)?;
    check_count("rule checks", rule.checks.len(), limits.max_components)?;
    config
        .checks
        .iter()
        .try_for_each(|check| check_text("check id", check, limits.max_text_bytes))?;
    if rule.checks.is_empty() {
        Err(rule_error(component, "no check"))
    } else if rule.checks.iter().any(|check| !config.checks.contains(check)) {
        Err(rule_error(component, "unknown check id"))
    } else if rule.degraded_after == 0 || rule.down_after == 0 || rule.recover_after == 0 || rule.window_seconds == 0 {
        Err(rule_error(component, "zero count"))
    } else if rule.degraded_after > rule.down_after {
        Err(rule_error(component, "degraded_after above down_after"))
    } else if rule.unknown_state == Some(ComponentState::Operational) {
        Err(rule_error(component, "unknown shown as operational"))
    } else {
        Ok(())
    }
}


pub fn invalid_checks(field: &'static str, reason: &'static str) -> StatusPageError {
    StatusPageError::InvalidChecks { field, reason }
}


/// The locations and check ids the state queries are built from, and the bounds that keep a round small.
pub fn validate_states(config: &PageConfig) -> Result<(), StatusPageError> {
    let rules: Vec<(&ComponentConfig, &RuleConfig)> = config
        .components
        .iter()
        .filter_map(|component| component.rule.as_ref().map(|rule| (component, rule)))
        .collect();
    let distinct: BTreeSet<&str> = config.checks.iter().map(String::as_str).collect();
    let rule_checks: BTreeSet<&str> = rules.iter().flat_map(|(_, rule)| rule.checks.iter().map(String::as_str)).collect();
    let unique: BTreeSet<&str> = config.locations.iter().map(String::as_str).collect();
    check_count("locations", config.locations.len(), MAX_LOCATIONS)?;
    check_count("state queries", rule_checks.len() * config.locations.len(), MAX_STATE_QUERIES)?;
    rules.iter().try_for_each(|(component, rule)| {
        if rule.window_seconds > MAX_STATE_WINDOW_SECONDS {
            Err(rule_error(component, "window_seconds too large"))
        } else if rule.recover_after > MAX_RECOVER_AFTER {
            Err(rule_error(component, "recover_after too large"))
        } else {
            Ok(())
        }
    })?;
    if !config.locations.iter().all(|location| is_location(location)) {
        Err(invalid_checks("locations", "not an ASCII identifier"))
    } else if unique.len() != config.locations.len() {
        Err(invalid_checks("locations", "duplicate"))
    } else if !rules.is_empty() && config.locations.is_empty() {
        Err(invalid_checks("locations", "a rule needs at least one location"))
    } else if !config.checks.iter().all(|check| is_stored_check(check)) {
        Err(invalid_checks("checks", "not a stored check label"))
    } else if distinct.len() != config.checks.len() {
        Err(invalid_checks("checks", "duplicate"))
    } else {
        Ok(())
    }
}


pub fn validate_config(config: &PageConfig, limits: &Limits) -> Result<(), StatusPageError> {
    let limit = limits.max_text_bytes;
    check_count("components", config.components.len(), limits.max_components)?;
    check_text("id", &config.id, limit)?;
    check_text("tenant", &config.tenant, limit)?;
    check_display_text("title", &config.title, limit)?;
    config.components.iter().try_for_each(|component| {
        check_display_text("component name", &component.name, limit).and_then(|()| check_text("service", &component.service, limit))
    })?;
    config.components.iter().try_for_each(|component| {
        component
            .rule
            .as_ref()
            .map_or(Ok(()), |rule| validate_rule(config, component, rule, limits))
    })?;
    validate_states(config)?;
    let services: BTreeSet<&str> = config.components.iter().map(|component| component.service.as_str()).collect();
    if services.len() == config.components.len() {
        Ok(())
    } else {
        Err(StatusPageError::DuplicateService)
    }
}


pub fn load_config(path: &Path, limits: &Limits) -> Result<PageConfig, StatusPageError> {
    let config: PageConfig = load_file(path)?;
    validate_config(&config, limits)?;
    Ok(config)
}
