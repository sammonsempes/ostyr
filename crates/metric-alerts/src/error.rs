use crate::round::MAX_ROUND_STATES;
use crate::rules::{MAX_FILE_BYTES, MAX_LABELS, MAX_RULES};
use crate::sets::{MAX_EXCEPTED_URL_BYTES, MAX_SETS_PER_RULE};
use crate::token::shown;
use core_config::error::ConfigError;
use core_pg::error::PgError;
use siem_schema::error::SchemaError;
use thiserror::Error;


#[derive(Debug, Error)]
pub enum RuleError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("{file}: larger than {} bytes", MAX_FILE_BYTES)]
    FileTooLarge { file: String },
    #[error("{file}: {count} rules, at most {} allowed", MAX_RULES)]
    TooManyRules { file: String, count: usize },
    #[error(
        "{file}: {states} alert states ({} for a rule with for_each, 1 for any other), at most {} allowed",
        MAX_SETS_PER_RULE,
        MAX_ROUND_STATES
    )]
    TooManyStates { file: String, states: usize },
    #[error("{file}: rule `{}`: invalid `{field}`", shown(.rule))]
    Invalid { file: String, rule: String, field: &'static str },
    #[error("{file}: rule `{}`: except: {bytes} bytes once written in the request URL, at most {} allowed", shown(.rule), MAX_EXCEPTED_URL_BYTES)]
    ExceptTooLong { file: String, rule: String, bytes: usize },
    #[error("{file}: duplicate rule id `{}`", shown(.rule))]
    DuplicateId { file: String, rule: String },
    #[error("rule `{}`: {count} selector labels, at most {} allowed", shown(.rule), MAX_LABELS)]
    TooManySelectors { rule: String, count: usize },
    #[error("evaluation time does not fit a timestamp")]
    Time(#[from] std::num::TryFromIntError),
    #[error("evaluation time out of range")]
    TimeOutOfRange,
    #[error("invalid tenant id")]
    InvalidTenant(#[source] PgError),
    #[error(transparent)]
    Schema(#[from] SchemaError),
}
