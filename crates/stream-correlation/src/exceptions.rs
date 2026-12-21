//! Narrow exceptions: an operator file whose entries stop one base rule matching an event that carries every listed `field = value`.

use crate::field::lookup;
use crate::ruleset::{index_references, RuleSet};
use core_config::error::ConfigError;
use core_config::parse::parse_document;
use core_config::strict::{refuse, refuse_features, refuse_forbidden_bytes, Rules};
#[cfg(unix)]
use core_config::trusted_file::read_trusted_utf8;
use serde::Deserialize;
use serde_json::Value;
use serde_saphyr::granit_parser::{Event, Parser, ScanError, Span};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
#[cfg(unix)]
use std::path::Path;
use tracing::debug;


pub const MAX_EXCEPTIONS: usize = 256;


pub const MAX_EXCEPTION_FIELDS: usize = 4;


pub const MAX_EXCEPTIONS_TEXT_BYTES: usize = 65_536;


pub const MAX_EXCEPTIONS_FILE_BYTES: u64 = 65_536;


pub const MAX_REFERENCE_BYTES: usize = 64;


pub const MAX_FIELD_SEGMENTS: usize = 8;


pub const MAX_VALUE_BYTES: usize = 256;


pub const FIRST_PRINTABLE: u8 = 0x20;


pub const LAST_PRINTABLE: u8 = 0x7E;


pub const ADJACENT: usize = 2;


pub const ENTRY_DEPTH: usize = 2;


pub const PAIR_DEPTH: usize = 4;


pub const MAX_OPEN_DEPTH: usize = 4;


pub const LIST_KEY: &str = "exceptions";


pub const INVALID_FILE: &str = "the document is not a valid exceptions file";


pub const TOO_LARGE: &str = "the file is too large";


pub const TOO_DEEP: &str = "the document nests too deeply";


pub const DUPLICATE_BASE: &str = "duplicate base rule identifier";


pub const EXCEPTION_RULES: Rules<'static> = Rules {
    list_key: LIST_KEY,
    invalid_text: INVALID_FILE,
    allow_flow: false,
    show_line: false,
};


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExceptionPair {
    pub field: String,
    pub value: String,
}


/// One entry: the base rule position it applies to, its pairs sorted by field, and the digest that names it in the counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exception {
    pub rule: usize,
    pub pairs: Vec<ExceptionPair>,
    pub digest: String,
}


#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Exceptions {
    pub entries: Vec<Exception>,
}


#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawFile {
    pub exceptions: Vec<RawEntry>,
}


#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawEntry {
    pub rule: String,
    #[serde(rename = "match")]
    pub pairs: Vec<RawPair>,
}


#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawPair {
    pub field: String,
    pub value: String,
}


/// Where the count walk is: nesting depth, entries seen, pairs seen in the current entry.
#[derive(Debug, Clone, Copy)]
pub struct Count {
    pub depth: usize,
    pub entries: usize,
    pub pairs: usize,
}


pub const COUNT_START: Count = Count {
    depth: 0,
    entries: 0,
    pairs: 0,
};


/// A rule reference: 1 to 64 bytes of lowercase ASCII letters, digits, `.`, `_` and `-`, starting with a letter or digit.
pub fn valid_reference(text: &str) -> bool {
    let bytes = text.as_bytes();
    let starts_well = bytes.first().is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit());
    starts_well
        && bytes.len() <= MAX_REFERENCE_BYTES
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-'))
}


pub fn valid_segment(segment: &str) -> bool {
    let bytes = segment.as_bytes();
    bytes.first().is_some_and(u8::is_ascii_lowercase)
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_')
}


/// An ECS dotted path: 1 to 8 segments of lowercase ASCII letters, digits and `_`, each starting with a letter.
pub fn valid_field(text: &str) -> bool {
    text.split('.').count() <= MAX_FIELD_SEGMENTS && text.split('.').all(valid_segment)
}


/// An exact value: 1 to 256 printable ASCII bytes.
pub fn valid_value(text: &str) -> bool {
    let bytes = text.as_bytes();
    !bytes.is_empty() && bytes.len() <= MAX_VALUE_BYTES && bytes.iter().all(|byte| (FIRST_PRINTABLE..=LAST_PRINTABLE).contains(byte))
}


/// The count after one event, or the named bound it exceeds; counts entries and the pairs of each entry before anything is built.
pub fn count_step(count: Count, item: Result<(Event<'_>, Span), ScanError>) -> Result<Count, String> {
    let (event, _) = item.map_err(|_| INVALID_FILE.to_owned())?;
    let opens = matches!(event, Event::SequenceStart(..) | Event::MappingStart(..));
    let mapping = matches!(event, Event::MappingStart(..));
    let opens_entry = mapping && count.depth == ENTRY_DEPTH;
    let opens_pair = mapping && count.depth == PAIR_DEPTH;
    let counted = Count {
        depth: match event {
            Event::SequenceStart(..) | Event::MappingStart(..) => count.depth.saturating_add(1),
            Event::SequenceEnd | Event::MappingEnd => count.depth.saturating_sub(1),
            _ => count.depth,
        },
        entries: count.entries.saturating_add(usize::from(opens_entry)),
        pairs: if opens_entry {
            0
        } else {
            count.pairs.saturating_add(usize::from(opens_pair))
        },
    };
    if opens && count.depth > MAX_OPEN_DEPTH {
        Err(TOO_DEEP.to_owned())
    } else if counted.entries > MAX_EXCEPTIONS {
        Err(format!("{LIST_KEY}[{MAX_EXCEPTIONS}]: too many entries"))
    } else if counted.pairs > MAX_EXCEPTION_FIELDS {
        Err(format!("{LIST_KEY}[{}]: too many match pairs", counted.entries.saturating_sub(1)))
    } else {
        Ok(counted)
    }
}


/// Pass 1: the entry and pair counts on the YAML events, with fixed text.
pub fn count_bounds(text: &str, file: &str) -> Result<(), ConfigError> {
    Parser::new_from_str(text)
        .try_fold(COUNT_START, count_step)
        .map(drop)
        .map_err(|reason| refuse(file, reason))
}


/// The name of an entry in the counters: the SHA-256 of its written rule reference and its pairs sorted by field.
pub fn entry_digest(reference: &str, pairs: &[ExceptionPair]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(reference.as_bytes());
    pairs.iter().for_each(|pair| {
        hasher.update(b"\n");
        hasher.update(pair.field.as_bytes());
        hasher.update(b"\n");
        hasher.update(pair.value.as_bytes());
    });
    format!("{:x}", hasher.finalize())
}


fn build_pair(pair: &RawPair, index: usize, file: &str) -> Result<ExceptionPair, ConfigError> {
    if !valid_field(&pair.field) {
        Err(refuse(file, format!("{LIST_KEY}[{index}]: invalid field")))
    } else if !valid_value(&pair.value) {
        Err(refuse(file, format!("{LIST_KEY}[{index}]: invalid value")))
    } else {
        Ok(ExceptionPair {
            field: pair.field.clone(),
            value: pair.value.clone(),
        })
    }
}


fn build_pairs(raw: &[RawPair], index: usize, file: &str) -> Result<Vec<ExceptionPair>, ConfigError> {
    let mut pairs = raw
        .iter()
        .map(|pair| build_pair(pair, index, file))
        .collect::<Result<Vec<ExceptionPair>, ConfigError>>()?;
    pairs.sort_by(|left, right| left.field.cmp(&right.field));
    if pairs.is_empty() {
        Err(refuse(file, format!("{LIST_KEY}[{index}]: no match pairs")))
    } else if pairs
        .windows(ADJACENT)
        .any(|window| window.first().map(|pair| &pair.field) == window.get(1).map(|pair| &pair.field))
    {
        Err(refuse(file, format!("{LIST_KEY}[{index}]: duplicate field")))
    } else {
        Ok(pairs)
    }
}


fn build_entry(raw: &RawEntry, index: usize, references: &BTreeMap<String, usize>, file: &str) -> Result<Exception, ConfigError> {
    if valid_reference(&raw.rule) {
        let rule = references
            .get(&raw.rule)
            .copied()
            .ok_or_else(|| refuse(file, format!("{LIST_KEY}[{index}]: unknown base rule")))?;
        let pairs = build_pairs(&raw.pairs, index, file)?;
        Ok(Exception {
            rule,
            digest: entry_digest(&raw.rule, &pairs),
            pairs,
        })
    } else {
        Err(refuse(file, format!("{LIST_KEY}[{index}]: invalid rule reference")))
    }
}


fn add_entry(mut built: Vec<Exception>, index: usize, exception: Exception, file: &str) -> Result<Vec<Exception>, ConfigError> {
    if built.iter().any(|seen| seen.rule == exception.rule && seen.pairs == exception.pairs) {
        Err(refuse(file, format!("{LIST_KEY}[{index}]: duplicate entry")))
    } else {
        built.push(exception);
        Ok(built)
    }
}


/// Parses one exceptions file against the base rules of `ruleset`: size, bytes, YAML features and counts are checked before the typed pass, every refusal names the entry index and never a value.
pub fn parse_exceptions(text: &str, file: &str, ruleset: &RuleSet) -> Result<Exceptions, ConfigError> {
    if text.len() <= MAX_EXCEPTIONS_TEXT_BYTES {
        refuse_forbidden_bytes(text, file)?;
        refuse_features(text, file, EXCEPTION_RULES)?;
        count_bounds(text, file)?;
        let raw: RawFile = parse_document(text, file).map_err(|_| refuse(file, INVALID_FILE.to_owned()))?;
        let references = index_references(&ruleset.bases).map_err(|_| refuse(file, DUPLICATE_BASE.to_owned()))?;
        let entries = raw.exceptions.iter().enumerate().try_fold(Vec::new(), |built, (index, entry)| {
            let exception = build_entry(entry, index, &references, file)?;
            add_entry(built, index, exception, file)
        })?;
        Ok(Exceptions { entries })
    } else {
        Err(refuse(file, TOO_LARGE.to_owned()))
    }
}


/// Reads the file once through the trusted-file reader (owner, mode and size judged on the handle) and parses those bytes.
#[cfg(unix)]
pub fn read_exceptions(path: &Path, file: &str, ruleset: &RuleSet) -> Result<Exceptions, ConfigError> {
    let text = read_trusted_utf8(path, MAX_EXCEPTIONS_FILE_BYTES).map_err(|error| refuse(file, format!("cannot read: {error}")))?;
    parse_exceptions(&text, file, ruleset)
}


fn scalar_equals(value: &Value, expected: &str) -> bool {
    match value {
        Value::String(text) => text == expected,
        Value::Number(number) => number.to_string() == expected,
        Value::Bool(flag) => flag.to_string() == expected,
        _ => false,
    }
}


/// The field yields exactly one scalar and it equals `expected`; an array of several elements, a missing field or an object never matches.
pub fn single_equals(event: &Value, field: &str, expected: &str) -> bool {
    lookup(event, field).is_some_and(|value| match value {
        Value::Array(items) => matches!(items.as_slice(), [only] if scalar_equals(only, expected)),
        other => scalar_equals(other, expected),
    })
}


/// An entry without pairs never matches: it would otherwise suppress every event of its rule.
pub fn exception_matches(exception: &Exception, event: &Value) -> bool {
    !exception.pairs.is_empty() && exception.pairs.iter().all(|pair| single_equals(event, &pair.field, &pair.value))
}


/// Clears the match of every base rule an entry suppresses for this event and counts each suppression under the entry's digest.
pub fn suppress(matched: &mut [bool], exceptions: &Exceptions, event: &Value, suppressed: &mut BTreeMap<String, u64>) {
    exceptions.entries.iter().for_each(|exception| {
        let applies = matched.get(exception.rule).is_some_and(|flag| *flag) && exception_matches(exception, event);
        if let Some(flag) = matched.get_mut(exception.rule).filter(|_| applies) {
            *flag = false;
            let count = suppressed.entry(exception.digest.clone()).or_insert(0);
            *count = count.saturating_add(1);
            let digest = exception.digest.clone();
            debug!(digest, "event suppressed by an exception");
        }
    });
}
