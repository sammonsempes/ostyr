use crate::error::CorrelationError;
use core_config::error::ConfigError;
#[cfg(unix)]
use core_config::trusted_dir::TrustedDirError;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sigma_sql::error::SigmaError;
use std::collections::BTreeSet;
use thiserror::Error;


pub const MANIFEST_NAME: &str = "pack.yaml";


pub const MAX_PACK_YAML_BYTES: u64 = 65_536;


pub const MAX_PACK_FILE_BYTES: u64 = 2_097_152;


pub const MAX_PACK_BYTES: u64 = 8_388_608;


pub const MAX_PACK_FILES: usize = 128;


pub const MAX_PACK_RULES: usize = 512;


pub const MAX_CORPUS_CASES: usize = 64;


pub const MAX_EXPECT_PER_CASE: usize = 64;


pub const MAX_PACK_EVENTS: usize = 10_000;


pub const MAX_CORPUS_EVENTS: usize = 1_000;


pub const MAX_EVENT_BYTES: usize = 65_536;


pub const MAX_NAME_CHARS: usize = 64;


pub const ID_HASH_CHARS: usize = 8;


#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub mapping: String,
    pub rules: Vec<String>,
    pub corpus: Vec<Case>,
}


#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub name: String,
    pub events: String,
    pub expect: Vec<Expect>,
}


#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expect {
    pub rule: String,
    pub count: u64,
}


/// Every refusal is fixed text plus names that passed a grammar (anything else is `#` and a digest prefix); none holds document, event or timestamp text.
#[derive(Debug, Error)]
pub enum PackError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("{file}: rule {rule}: {class}")]
    Rules { file: String, rule: String, class: &'static str },
    #[cfg(unix)]
    #[error(transparent)]
    Directory(#[from] TrustedDirError),
    #[cfg(not(unix))]
    #[error("rule packs need a Unix host")]
    Platform,
    #[error("{file}: {reason}")]
    Refused { file: String, reason: &'static str },
    #[error("{file}: {name}: {reason}")]
    Named { file: String, name: String, reason: &'static str },
    #[error("{file}: case {case}: line {line}: {class}")]
    Corpus {
        file: String,
        case: String,
        line: usize,
        class: &'static str,
    },
    #[error("{file}: case {case}: line {line}: not JSON at column {column}")]
    NotJson {
        file: String,
        case: String,
        line: usize,
        column: usize,
    },
    #[error("{file}: case {case}: rule {rule}: count mismatch, expected {expected}, got {got}")]
    Mismatch {
        file: String,
        case: String,
        rule: String,
        expected: u64,
        got: u64,
    },
    #[error("base rule {position} ({title}): {class}")]
    Sql { position: usize, title: String, class: &'static str },
}


pub const NO_RULE: &str = "-";


pub const NO_FILE: &str = "rules";


/// A fixed class per variant of the rule parser's error; its own text quotes ids, titles and keys of the document.
pub fn correlation_class(error: &CorrelationError) -> &'static str {
    match error {
        CorrelationError::Sigma(sigma) => sql_class(sigma),
        CorrelationError::Unsupported { .. } => "unsupported construct",
        CorrelationError::Invalid { .. } => "invalid field",
        CorrelationError::Schema { .. } => "invalid document",
        CorrelationError::UnknownReference { .. } => "unknown rule reference",
        CorrelationError::Config(_) => "invalid YAML",
        CorrelationError::Duplicate(_) => "duplicate rule identifier",
        _ => "invalid rule",
    }
}


/// The rule a parser error names, as an identifier or its digest; never the raw text.
pub fn correlation_rule(error: &CorrelationError) -> String {
    let named = match error {
        CorrelationError::Duplicate(rule)
        | CorrelationError::Unsupported { rule, .. }
        | CorrelationError::Invalid { rule, .. }
        | CorrelationError::Schema { rule, .. }
        | CorrelationError::UnknownReference { rule } => Some(rule.as_str()),
        CorrelationError::Sigma(SigmaError::Unsupported { rule, .. })
        | CorrelationError::Sigma(SigmaError::UnknownModifier { rule, .. })
        | CorrelationError::Sigma(SigmaError::UnmappedField { rule, .. })
        | CorrelationError::Sigma(SigmaError::BadCondition { rule, .. })
        | CorrelationError::Sigma(SigmaError::MissingSelection { rule, .. })
        | CorrelationError::Sigma(SigmaError::BadValue { rule, .. }) => Some(rule.as_str()),
        _ => None,
    };
    named.map_or_else(|| NO_RULE.to_string(), shown_id)
}


/// The rule parser's error as one line of fixed text: the file, the rule by identifier or digest, and a fixed class.
pub fn rule_parser_refusal(error: CorrelationError) -> PackError {
    let (file, inner) = match error {
        CorrelationError::InFile { file, source } => (shown_id(&file), *source),
        other => (NO_FILE.to_string(), other),
    };
    PackError::Rules {
        file,
        rule: correlation_rule(&inner),
        class: correlation_class(&inner),
    }
}


pub fn digest_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}


/// `[A-Za-z0-9._-]` and at most `MAX_NAME_CHARS` characters, not empty.
pub fn valid_id(text: &str) -> bool {
    !text.is_empty()
        && text.chars().count() <= MAX_NAME_CHARS
        && text
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-'))
}


/// The text itself when it is a plain identifier, else `#` and a SHA-256 prefix: a name from a document never reaches an error raw.
pub fn shown_id(text: &str) -> String {
    if valid_id(text) {
        text.to_string()
    } else {
        let digest = digest_hex(text.as_bytes());
        format!("#{}", digest.chars().take(ID_HASH_CHARS).collect::<String>())
    }
}


/// One path segment: an identifier that does not start with `-` or `.`.
pub fn valid_file_name(text: &str) -> bool {
    valid_id(text) && !text.starts_with(['-', '.'])
}


/// `[a-z][a-z0-9_]{0,63}`.
pub fn valid_case_name(text: &str) -> bool {
    let mut characters = text.chars();
    text.chars().count() <= MAX_NAME_CHARS
        && characters.next().is_some_and(|first| first.is_ascii_lowercase())
        && characters.all(|next| next.is_ascii_lowercase() || next.is_ascii_digit() || next == '_')
}


pub fn refused(file: &str, reason: &'static str) -> PackError {
    PackError::Refused {
        file: shown_id(file),
        reason,
    }
}


pub fn named(file: &str, name: &str, reason: &'static str) -> PackError {
    PackError::Named {
        file: shown_id(file),
        name: shown_id(name),
        reason,
    }
}


/// Every file the manifest names, once each, in a stable order.
pub fn named_files(manifest: &Manifest) -> BTreeSet<&str> {
    [manifest.mapping.as_str()]
        .into_iter()
        .chain(manifest.rules.iter().map(String::as_str))
        .chain(manifest.corpus.iter().map(|case| case.events.as_str()))
        .collect()
}


fn check_files(manifest: &Manifest) -> Result<(), PackError> {
    let files = named_files(manifest);
    files
        .iter()
        .find(|name| !valid_file_name(name))
        .map_or(Ok(()), |name| Err(refused(name, "file name is not a plain name")))?;
    (files.len() < MAX_PACK_FILES)
        .then_some(())
        .ok_or_else(|| refused(MANIFEST_NAME, "too many files"))
}


fn check_case(case: &Case) -> Result<(), PackError> {
    valid_case_name(&case.name)
        .then_some(())
        .ok_or_else(|| refused(MANIFEST_NAME, "case name is not allowed"))?;
    (case.expect.len() <= MAX_EXPECT_PER_CASE)
        .then_some(())
        .ok_or_else(|| named(MANIFEST_NAME, &case.name, "too many expectations"))?;
    case.expect
        .iter()
        .try_fold(BTreeSet::new(), |mut seen, expect| {
            seen.insert(expect.rule.as_str())
                .then_some(seen)
                .ok_or_else(|| named(MANIFEST_NAME, &case.name, "a rule is expected twice"))
        })
        .map(drop)
}


/// Names, counts and duplicates of the manifest, checked before any other file is opened.
pub fn validate_manifest(manifest: &Manifest) -> Result<(), PackError> {
    check_files(manifest)?;
    (manifest.corpus.len() <= MAX_CORPUS_CASES)
        .then_some(())
        .ok_or_else(|| refused(MANIFEST_NAME, "too many cases"))?;
    manifest.corpus.iter().try_for_each(check_case)?;
    manifest
        .corpus
        .iter()
        .try_fold(BTreeSet::new(), |mut seen, case| {
            seen.insert(case.name.as_str())
                .then_some(seen)
                .ok_or_else(|| refused(MANIFEST_NAME, "a case name is used twice"))
        })
        .map(drop)
}


/// A fixed class per error variant of the SQL compiler; its own text may quote the rule.
pub fn sql_class(error: &SigmaError) -> &'static str {
    match error {
        SigmaError::Yaml(_) => "invalid YAML",
        SigmaError::Unsupported { .. } => "unsupported construct",
        SigmaError::UnknownModifier { .. } => "unknown modifier",
        SigmaError::UnmappedField { .. } => "unmapped field",
        SigmaError::BadCondition { .. } => "bad condition",
        SigmaError::MissingSelection { .. } => "missing selection",
        SigmaError::BadValue { .. } => "bad value",
        SigmaError::BadIdentifier(_) => "bad identifier",
        SigmaError::Read { .. } => "read failure",
        SigmaError::Output(_) => "output failure",
        SigmaError::Usage => "usage",
    }
}
