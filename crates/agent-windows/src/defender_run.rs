use crate::defender::{defender_args, DEFENDER_DEADLINE_SECONDS, DEFENDER_MAX_OUTPUT_BYTES, MIN_DEFENDER_INTERVAL_SECONDS, POWERSHELL_PATH};
use crate::defender_parse::{parse_defender, refusal_reason};
use crate::envelope::{own_line, OwnLine};
use crate::error::DefenderError;
use crate::metrics::host_fields;
use crate::model::{RunEnd, RunRequest};
use crate::types::{Runner, Sink};
use serde_json::{json, Map, Value};
use time::OffsetDateTime;
use tracing::warn;


pub const DATASET_DEFENDER: &str = "ostyr.windows.defender";


/// An on/off state that was not read, never `off`.
pub const STATE_UNKNOWN: &str = "unknown";


/// The parser's flags and their columns under `ostyr.defender.`, each `on`, `off` or `unknown`.
pub const FLAG_COLUMNS: [(&str, &str); 6] = [
    ("am_service_enabled", "service"),
    ("antivirus_enabled", "antivirus"),
    ("real_time_protection_enabled", "real_time"),
    ("behavior_monitor_enabled", "behavior_monitor"),
    ("ioav_protection_enabled", "ioav"),
    ("tamper_protected", "tamper"),
];


/// The parser's values kept as read, or absent, and their columns.
pub const VALUE_COLUMNS: [(&str, &str); 5] = [
    ("am_running_mode", "running_mode"),
    ("antivirus_signature_last_updated", "signature_updated"),
    ("antivirus_signature_age", "signature_age_days"),
    ("asr_rules_refused", "asr_refused"),
    ("asr_rules_over_limit", "asr_over_limit"),
];


pub const FOLDER_ACCESS_WORD: &str = "controlled_folder_access_name";


/// The parser's fields that `defender_columns` reads by name; `controlled_folder_access` is said by its word.
pub const NAMED_FIELDS: [&str; 5] = ["controlled_folder_access", FOLDER_ACCESS_WORD, "asr_rules", "unknown", "findings"];


/// The parser's flags that, read as off, say that this PC is not protected.
pub const PROTECTION_FLAGS: [&str; 3] = ["am_service_enabled", "antivirus_enabled", "real_time_protection_enabled"];


/// One reading: its line, and whether it says that the protection is off (never for a refused reading).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefenderReading {
    pub line: String,
    pub off: bool,
}


pub fn flag_word(value: Option<&Value>) -> &'static str {
    match value {
        Some(Value::Bool(true)) => "on",
        Some(Value::Bool(false)) => "off",
        _ => STATE_UNKNOWN,
    }
}


pub fn is_mapped(name: &str) -> bool {
    FLAG_COLUMNS.iter().chain(&VALUE_COLUMNS).any(|(field, _)| *field == name) || NAMED_FIELDS.contains(&name)
}


pub fn list_field<'a>(fields: &'a Map<String, Value>, name: &str) -> &'a [Value] {
    fields.get(name).and_then(Value::as_array).map_or(&[], Vec::as_slice)
}


/// The named parts of an object joined by colons; an absent part is `missing`.
pub fn joined_parts(entry: &Value, parts: &[&str]) -> String {
    let texts: Vec<String> = parts
        .iter()
        .map(|part| match entry.get(*part) {
            Some(Value::String(text)) => text.clone(),
            Some(other) => other.to_string(),
            None => "missing".to_owned(),
        })
        .collect();
    texts.join(":")
}


/// What a finding adds to `unknown`: nothing when a counter column already says it.
pub fn finding_text(finding: &Value) -> Option<String> {
    match finding.as_str() {
        Some("asr_rules_refused" | "asr_rules_over_limit") => None,
        Some("asr_arrays_mismatch") => Some("asr_rules:arrays_mismatch".to_owned()),
        _ => Some("findings:unmapped".to_owned()),
    }
}


pub fn unknown_text(fields: &Map<String, Value>) -> String {
    let unread = list_field(fields, "unknown")
        .iter()
        .map(|entry| joined_parts(entry, &["field", "reason"]));
    let findings = list_field(fields, "findings").iter().filter_map(finding_text);
    let unmapped = fields.keys().filter(|name| !is_mapped(name)).map(|name| format!("{name}:unmapped"));
    unread.chain(findings).chain(unmapped).collect::<Vec<String>>().join(",")
}


pub fn state_words(fields: &Map<String, Value>) -> Map<String, Value> {
    let folder = fields.get(FOLDER_ACCESS_WORD).cloned().unwrap_or_else(|| json!(STATE_UNKNOWN));
    FLAG_COLUMNS
        .iter()
        .map(|(field, column)| ((*column).to_owned(), json!(flag_word(fields.get(*field)))))
        .chain([("folder_access".to_owned(), folder)])
        .collect()
}


pub fn defender_columns(fields: &Map<String, Value>) -> Map<String, Value> {
    let rules: Vec<String> = list_field(fields, "asr_rules")
        .iter()
        .map(|rule| joined_parts(rule, &["id", "action", "action_name"]))
        .collect();
    let mut columns = state_words(fields);
    columns.extend(
        VALUE_COLUMNS
            .iter()
            .filter_map(|(field, column)| fields.get(*field).map(|value| ((*column).to_owned(), value.clone()))),
    );
    columns.insert("asr_rules".to_owned(), json!(rules.join(",")));
    columns.insert("unknown".to_owned(), json!(unknown_text(fields)));
    columns
}


/// The one builder of the line: `host` is the accepted name of the PC, an absent key when it has none.
pub fn state_line(columns: Map<String, Value>, host: Option<&str>, stamp: OffsetDateTime) -> String {
    let mut fields = Map::new();
    fields.insert("host".to_owned(), Value::Object(host_fields(host)));
    fields.insert("ostyr".to_owned(), json!({"defender": columns}));
    own_line(OwnLine::Defender, stamp, fields)
}


pub fn defender_line(fields: &Map<String, Value>, host: Option<&str>, stamp: OffsetDateTime) -> String {
    state_line(defender_columns(fields), host, stamp)
}


/// A run that failed: every state `unknown` and the reason, so the last good row never stays the newest.
pub fn defender_refused_line(reason: &str, host: Option<&str>, stamp: OffsetDateTime) -> String {
    let mut columns = state_words(&Map::new());
    columns.insert("refused".to_owned(), json!(reason));
    state_line(columns, host, stamp)
}


pub fn is_off(fields: &Map<String, Value>) -> bool {
    PROTECTION_FLAGS.iter().any(|name| fields.get(*name) == Some(&Value::Bool(false)))
}


pub fn refused_reading(reason: &str, host: Option<&str>, stamp: OffsetDateTime) -> DefenderReading {
    DefenderReading {
        line: defender_refused_line(reason, host, stamp),
        off: false,
    }
}


pub fn parsed_reading(output: &[u8], host: Option<&str>, stamp: OffsetDateTime) -> DefenderReading {
    parse_defender(output).map_or_else(
        |refusal| refused_reading(refusal_reason(refusal), host, stamp),
        |fields| DefenderReading {
            line: defender_line(&fields, host, stamp),
            off: is_off(&fields),
        },
    )
}


/// One run as one reading; the clock is read once the run ended.
pub fn defender_once(runner: Runner<'_>, host: Option<&str>, now: fn() -> OffsetDateTime) -> DefenderReading {
    let args = defender_args();
    let request = RunRequest {
        program: POWERSHELL_PATH,
        args: &args,
        max_bytes: DEFENDER_MAX_OUTPUT_BYTES,
        deadline_seconds: DEFENDER_DEADLINE_SECONDS,
        environment: None,
        stop: None,
    };
    let mut output: Vec<u8> = Vec::new();
    let ended = runner(&request, &mut |chunk| output.extend_from_slice(chunk));
    let stamp = now();
    match ended {
        Ok(RunEnd::Done) => parsed_reading(&output, host, stamp),
        Ok(RunEnd::Capped) => refused_reading("oversized", host, stamp),
        Ok(RunEnd::Deadline) => refused_reading("timeout", host, stamp),
        Ok(RunEnd::Failed(None)) => refused_reading("no_exit_code", host, stamp),
        Ok(RunEnd::Failed(Some(_))) => refused_reading("exit_nonzero", host, stamp),
        Err(error) => {
            let text = error.to_string();
            warn!(error = %text, "defender run failed");
            refused_reading("run_failed", host, stamp)
        }
    }
}


pub fn run_defender_rounds(
    interval_seconds: u64,
    max_runs: u32,
    runner: Runner<'_>,
    host: Option<&str>,
    pause: &mut dyn FnMut(u64),
    sink: Sink<'_>,
    now: fn() -> OffsetDateTime,
) -> Result<u32, DefenderError> {
    if interval_seconds < MIN_DEFENDER_INTERVAL_SECONDS {
        Err(DefenderError::IntervalBelowFloor)
    } else {
        (0..max_runs)
            .try_for_each(|index| {
                sink(&defender_once(&mut *runner, host, now).line).map_err(DefenderError::Sink)?;
                if index + 1 < max_runs {
                    pause(interval_seconds);
                }
                Ok(())
            })
            .map(|()| max_runs)
    }
}
