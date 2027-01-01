use crate::baseline::season_seconds;
use crate::error::RuleError;
use crate::evaluate::ABSENCE_INTERVALS;
use crate::hourly::RULE_FAILING_ID;
use crate::model::{Capacity, Condition, Direction, Rule, RuleFile};
use crate::round::MAX_ROUND_STATES;
use crate::sets::{except_bytes, except_fault, set_fault, MAX_EXCEPTED_URL_BYTES, MAX_SETS_PER_RULE};
use crate::share::share_fault;
use crate::token::is_token;
use crate::types::Labels;
use core_config::error::ConfigError;
use core_config::parse::{parse_document, read_text};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;


pub const MAX_FILE_BYTES: u64 = 1_048_576;


pub const MAX_RULES: usize = 1000;


pub const MAX_METRIC_LEN: usize = 256;


pub const MAX_LABELS: usize = 16;


pub const MAX_LABEL_LEN: usize = 128;


pub const MAX_RUNBOOK_LEN: usize = 512;


pub const MIN_CONFIDENCE: f64 = 0.0;


pub const MAX_CONFIDENCE: f64 = 1.0;


pub const MIN_FIT_POINTS: usize = 2;


pub const MAX_FIT_POINTS: usize = 100_000;


pub const MIN_BASELINE_SAMPLES: usize = 2;


pub const EXCLUSIVE_FLOOR: f64 = 0.0;


pub const MIN_BASELINE_SEASONS: u64 = 2;


pub const MAX_DEVIATIONS: f64 = 1000.0;


pub const MAX_DURATION_SECONDS: u64 = 2_592_000;


/// Reads at most `MAX_FILE_BYTES` from `reader`, parses strictly and validates bounds; `file` only labels errors.
pub fn parse_rules(reader: &mut dyn Read, file: &str) -> Result<RuleFile, RuleError> {
    let text = read_text(&mut Read::take(reader, MAX_FILE_BYTES + 1), file)?;
    (text.len() as u64 <= MAX_FILE_BYTES)
        .then_some(())
        .ok_or_else(|| RuleError::FileTooLarge { file: file.to_string() })?;
    let rule_file = parse_document::<RuleFile>(&text, file)?;
    validate_rule_file(&rule_file, file)?;
    Ok(rule_file)
}


pub fn load_rules(path: &Path) -> Result<RuleFile, RuleError> {
    let file = path.display().to_string();
    let mut handle = File::open(path).map_err(|source| ConfigError::Io { file: file.clone(), source })?;
    parse_rules(&mut handle, &file)
}


pub fn validate_rule_file(rule_file: &RuleFile, file: &str) -> Result<(), RuleError> {
    (rule_file.rules.len() <= MAX_RULES)
        .then_some(())
        .ok_or_else(|| RuleError::TooManyRules {
            file: file.to_string(),
            count: rule_file.rules.len(),
        })?;
    let states = states_of(rule_file);
    (states <= MAX_ROUND_STATES).then_some(()).ok_or_else(|| RuleError::TooManyStates {
        file: file.to_string(),
        states,
    })?;
    rule_file
        .rules
        .iter()
        .try_fold(BTreeSet::new(), |mut seen, rule| {
            validate_rule(file, rule)?;
            seen.insert(rule.id.as_str()).then_some(seen).ok_or_else(|| RuleError::DuplicateId {
                file: file.to_string(),
                rule: rule.id.clone(),
            })
        })
        .map(|_| ())
}


/// The most alert states a round can hold for the file: a rule with `for_each` counts for every set it may watch.
pub fn states_of(rule_file: &RuleFile) -> usize {
    rule_file
        .rules
        .iter()
        .map(|rule| if rule.for_each.is_some() { MAX_SETS_PER_RULE } else { 1 })
        .sum()
}


pub fn validate_rule(file: &str, rule: &Rule) -> Result<(), RuleError> {
    let checks = [
        ("id", is_token(&rule.id) && rule.id != RULE_FAILING_ID),
        ("metric", bounded(&rule.metric, MAX_METRIC_LEN)),
        ("selector", labels_ok(&rule.selector)),
        ("labels", labels_ok(&rule.labels)),
        ("runbook", rule.runbook.len() <= MAX_RUNBOOK_LEN),
        ("for", rule.hold_for <= MAX_DURATION_SECONDS),
        ("close_after", rule.close_after <= MAX_DURATION_SECONDS),
        ("condition", condition_ok(&rule.condition)),
        (
            "close_after: at least 3 intervals with an absence condition",
            lasts_an_absence(&rule.condition, rule.close_after),
        ),
    ];
    let broken = checks.iter().find(|check| !check.1).map(|check| check.0);
    broken
        .or_else(|| set_fault(rule))
        .or_else(|| except_fault(rule))
        .or_else(|| share_fault(rule))
        .map_or(Ok(()), |field| {
            Err(RuleError::Invalid {
                file: file.to_string(),
                rule: rule.id.clone(),
                field,
            })
        })?;
    let bytes = except_bytes(rule);
    (bytes <= MAX_EXCEPTED_URL_BYTES).then_some(()).ok_or_else(|| RuleError::ExceptTooLong {
        file: file.to_string(),
        rule: rule.id.clone(),
        bytes,
    })
}


/// A shorter `close_after` would close the alert of a silent machine on one last point.
pub fn lasts_an_absence(condition: &Condition, close_after: u64) -> bool {
    match condition {
        Condition::Absence { interval } => close_after >= ABSENCE_INTERVALS.saturating_mul(*interval),
        _ => true,
    }
}


pub fn bounded(text: &str, max: usize) -> bool {
    (1..=max).contains(&text.len())
}


pub fn labels_ok(labels: &Labels) -> bool {
    labels.len() <= MAX_LABELS
        && labels
            .iter()
            .all(|(key, value)| bounded(key, MAX_LABEL_LEN) && bounded(value, MAX_LABEL_LEN))
}


pub fn condition_ok(condition: &Condition) -> bool {
    match condition {
        Condition::Threshold { direction, threshold, clear } | Condition::Rate { direction, threshold, clear } => {
            threshold.is_finite() && clear.is_none_or(|level| level.is_finite() && clear_side_ok(*direction, level, *threshold))
        }
        Condition::Absence { interval } => (1..=MAX_DURATION_SECONDS).contains(interval),
        Condition::Baseline {
            season,
            history,
            deviations,
            clear,
            min_samples,
            min_scale,
            ..
        } => {
            (season_seconds(*season).saturating_mul(MIN_BASELINE_SEASONS)..=MAX_DURATION_SECONDS).contains(history)
                && *deviations > EXCLUSIVE_FLOOR
                && *deviations <= MAX_DEVIATIONS
                && clear.is_none_or(|level| level.is_finite() && level <= *deviations)
                && (MIN_BASELINE_SAMPLES..=MAX_FIT_POINTS).contains(min_samples)
                && min_scale.is_finite()
                && *min_scale > EXCLUSIVE_FLOOR
        }
        Condition::Forecast {
            window,
            capacity,
            horizon,
            min_confidence,
            min_points,
        } => {
            (1..=MAX_DURATION_SECONDS).contains(window)
                && (1..=MAX_DURATION_SECONDS).contains(horizon)
                && (MIN_CONFIDENCE..=MAX_CONFIDENCE).contains(min_confidence)
                && (MIN_FIT_POINTS..=MAX_FIT_POINTS).contains(min_points)
                && capacity_ok(capacity)
        }
    }
}


pub fn capacity_ok(capacity: &Capacity) -> bool {
    match capacity {
        Capacity::Fixed { value } => value.is_finite(),
        Capacity::Metric { name } => bounded(name, MAX_METRIC_LEN),
    }
}


pub fn clear_side_ok(direction: Direction, clear: f64, threshold: f64) -> bool {
    match direction {
        Direction::Above => clear <= threshold,
        Direction::Below => clear >= threshold,
    }
}
