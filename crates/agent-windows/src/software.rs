//! The winget list run: one fixed command as SYSTEM, its table parsed by `patch-inventory`, spooled as software lines and one summary line.

use crate::envelope::{own_line, run_stamp, OwnLine};
use crate::types::Runner;
use crate::winget::{capture, error_exit_code, error_name, WingetLines, ORIGIN, SKIP_EVENT_TOO_LONG};
use crate::winget_find::{FindError, Located};
use patch_inventory::limits::default_limits;
use patch_inventory::model::WingetSkip;
use patch_inventory::winget_list::{parse_winget_list, Software, SoftwareList};
use serde_json::{json, Map, Value};


pub const LIST_ARGUMENTS: [&str; 5] = ["list", "--source", "winget", "--accept-source-agreements", "--disable-interactivity"];


pub const DATASET_SOFTWARE: &str = "ostyr.software";


pub const DATASET_SOFTWARE_SUMMARY: &str = "ostyr.software.summary";


pub const OUTCOME_OK: &str = "ok";


pub const OUTCOME_ALL_MALFORMED: &str = "all_rows_malformed";


pub const OUTCOME_SPOOL_FULL: &str = "spool_full";


/// What the software summary says apart from the counts.
#[derive(Debug, Clone, Default)]
pub struct SoftwareFacts {
    pub run_id: u64,
    pub outcome: String,
    pub count: usize,
    pub exit_code: Option<i32>,
    pub truncated: usize,
    pub oversized: usize,
    pub preamble_lines: usize,
    pub skipped: Map<String, Value>,
    pub malformed_rows: Vec<usize>,
}


pub fn list_arguments() -> Vec<String> {
    LIST_ARGUMENTS.iter().map(|argument| (*argument).to_owned()).collect()
}


/// The column name of a skip reason under `ostyr.software.skipped.`; `Truncated` has its own field.
pub fn skip_key(skip: WingetSkip) -> &'static str {
    match skip {
        WingetSkip::Malformed => "malformed",
        WingetSkip::UnknownInstalledVersion => "unknown_version",
        WingetSkip::Duplicate => "duplicate",
        WingetSkip::Truncated => "truncated",
        WingetSkip::LineTooLong => "line_too_long",
        WingetSkip::ControlCharacters => "control_chars",
    }
}


pub fn software_line(run_id: u64, software: &Software) -> String {
    let mut package = Map::new();
    package.insert("name".to_owned(), json!(software.id));
    if let Some(version) = &software.version {
        package.insert("version".to_owned(), json!(version));
    }
    let mut fields = Map::new();
    fields.insert("package".to_owned(), Value::Object(package));
    fields.insert("ostyr".to_owned(), json!({"software": {"run_id": run_id, "source": ORIGIN}}));
    own_line(OwnLine::Software, run_stamp(run_id), fields)
}


pub fn software_summary_line(facts: &SoftwareFacts) -> String {
    let mut skipped = facts.skipped.clone();
    if facts.oversized > 0 {
        skipped.insert(SKIP_EVENT_TOO_LONG.to_owned(), json!(facts.oversized));
    }
    let mut details = Map::new();
    details.insert("run_id".to_owned(), json!(facts.run_id));
    details.insert("count".to_owned(), json!(facts.count));
    details.insert("outcome".to_owned(), json!(facts.outcome));
    details.insert("source".to_owned(), json!(ORIGIN));
    details.insert("skipped".to_owned(), Value::Object(skipped));
    if let Some(code) = facts.exit_code {
        details.insert("exit_code".to_owned(), json!(code));
    }
    if facts.truncated > 0 {
        details.insert("truncated".to_owned(), json!(facts.truncated));
    }
    if facts.preamble_lines > 0 {
        details.insert("preamble_lines".to_owned(), json!(facts.preamble_lines));
    }
    if !facts.malformed_rows.is_empty() {
        let rows: Vec<String> = facts.malformed_rows.iter().map(usize::to_string).collect();
        details.insert("malformed_rows".to_owned(), json!(rows.join(",")));
    }
    let mut fields = Map::new();
    fields.insert("ostyr".to_owned(), json!({"software": details}));
    own_line(OwnLine::SoftwareSummary, run_stamp(facts.run_id), fields)
}


/// A run that produced no table: one summary line naming why, no software line.
pub fn software_failure_lines(run_id: u64, outcome: &str, exit_code: Option<i32>) -> WingetLines {
    let facts = SoftwareFacts {
        run_id,
        outcome: outcome.to_owned(),
        exit_code,
        ..SoftwareFacts::default()
    };
    WingetLines {
        lines: vec![software_summary_line(&facts)],
        updates: 0,
    }
}


/// The `spool_full` summary that replaces a run whose lines would not fit.
pub fn software_full_line(run_id: u64) -> String {
    let facts = SoftwareFacts {
        run_id,
        outcome: OUTCOME_SPOOL_FULL.to_owned(),
        ..SoftwareFacts::default()
    };
    software_summary_line(&facts)
}


pub fn skipped_map(list: &SoftwareList) -> Map<String, Value> {
    list.skipped
        .iter()
        .filter(|(skip, _)| **skip != WingetSkip::Truncated)
        .map(|(skip, total)| (skip_key(*skip).to_owned(), json!(total)))
        .collect()
}


/// The lines of a parsed table: one per program within the line limit, then the summary; a table of malformed rows only is never `ok`.
pub fn software_inventory_lines(run_id: u64, line_limit: usize, list: &SoftwareList) -> WingetLines {
    let mut lines: Vec<String> = list
        .items
        .iter()
        .map(|software| software_line(run_id, software))
        .filter(|line| line.len() <= line_limit)
        .collect();
    let malformed = list.skipped.get(&WingetSkip::Malformed).is_some_and(|total| *total > 0);
    let facts = SoftwareFacts {
        run_id,
        outcome: if list.items.is_empty() && malformed {
            OUTCOME_ALL_MALFORMED
        } else {
            OUTCOME_OK
        }
        .to_owned(),
        count: lines.len(),
        truncated: list.skipped.get(&WingetSkip::Truncated).copied().unwrap_or(0),
        oversized: list.items.len() - lines.len(),
        preamble_lines: list.preamble_lines,
        skipped: skipped_map(list),
        malformed_rows: list.malformed_rows.clone(),
        ..SoftwareFacts::default()
    };
    let updates = lines.len();
    lines.push(software_summary_line(&facts));
    WingetLines { lines, updates }
}


/// Parses the captured bytes with the exit code of the run: a parser error is one named summary line and no software line.
pub fn parsed_software(run_id: u64, line_limit: usize, output: &[u8], code: i32) -> WingetLines {
    match parse_winget_list(output, code, &default_limits()) {
        Ok(list) => software_inventory_lines(run_id, line_limit, &list),
        Err(error) => software_failure_lines(run_id, error_name(&error), error_exit_code(&error)),
    }
}


/// The list run: same program lookup, environment, deadline and byte cap as the update run, the list arguments.
pub fn software_lines(runner: Runner<'_>, located: &Result<Located, FindError>, run_id: u64, line_limit: usize) -> WingetLines {
    match capture(runner, located, &list_arguments()) {
        Ok((output, code)) => parsed_software(run_id, line_limit, &output, code),
        Err(name) => software_failure_lines(run_id, name, None),
    }
}
