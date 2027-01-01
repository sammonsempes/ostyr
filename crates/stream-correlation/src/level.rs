use crate::correlation::invalid;
use crate::error::CorrelationError;
use alerts::store::is_readable;
use ecs_normalise::suricata::is_unsafe;
use serde::{Deserialize, Serialize};
use unicode_general_category::{get_general_category, GeneralCategory};


pub const MAX_TITLE_CHARS: usize = 200;


pub const DEFAULT_LEVEL: Level = Level::Medium;


/// Sigma severity, ordered from the least to the most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}


pub const LEVELS: &[(&str, Level)] = &[
    ("informational", Level::Informational),
    ("low", Level::Low),
    ("medium", Level::Medium),
    ("high", Level::High),
    ("critical", Level::Critical),
];


/// Parses a Sigma `level`; a missing one is `None`, an unknown one is refused without echoing it.
pub fn parse_level(rule: &str, text: Option<&str>) -> Result<Option<Level>, CorrelationError> {
    text.map(|word| {
        LEVELS
            .iter()
            .find(|(name, _)| *name == word)
            .map(|(_, level)| *level)
            .ok_or_else(|| invalid(rule, "level", "not one of informational, low, medium, high or critical".to_string()))
    })
    .transpose()
}


/// The longest run of consecutive combining marks (Mn, Mc, Me) a title may hold, status-page's bound.
pub const MAX_MARKS_PER_BASE: usize = 6;


pub fn is_mark(character: char) -> bool {
    matches!(
        get_general_category(character),
        GeneralCategory::NonspacingMark | GeneralCategory::SpacingMark | GeneralCategory::EnclosingMark
    )
}


/// The longest run of consecutive mark characters in the text.
pub fn longest_mark_run(text: &str) -> usize {
    text.chars()
        .fold((0, 0), |(run, longest): (usize, usize), character| {
            let next = if is_mark(character) { run + 1 } else { 0 };
            (next, longest.max(next))
        })
        .1
}


/// Refuses a title that is empty, too long, unsafe (`ecs_normalise::suricata::is_unsafe`), shows nothing or stacks marks; names the rule by `rule`.
pub fn check_title(rule: &str, title: &str) -> Result<(), CorrelationError> {
    if title.trim().is_empty() {
        Err(invalid(rule, "title", "empty".to_string()))
    } else if title.chars().count() > MAX_TITLE_CHARS {
        Err(invalid(rule, "title", "too long".to_string()))
    } else if title.chars().any(is_unsafe) {
        Err(invalid(rule, "title", "holds an invisible or line-splitting character".to_string()))
    } else if !is_readable(title) {
        Err(invalid(rule, "title", "shows no letter or number".to_string()))
    } else if longest_mark_run(title) > MAX_MARKS_PER_BASE {
        Err(invalid(rule, "title", "stacks too many combining marks".to_string()))
    } else {
        Ok(())
    }
}


/// The most severe of the levels, `DEFAULT_LEVEL` when there are none.
pub fn highest(levels: impl Iterator<Item = Level>) -> Level {
    levels.max().unwrap_or(DEFAULT_LEVEL)
}
