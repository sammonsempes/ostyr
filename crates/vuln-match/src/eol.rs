//! The table of end dates: its strict read, the packages past their end and the stage of a machine's system.

use crate::error::EolError;
use crate::limits::{
    EOL_NOTICE_DAYS, EOL_URGENT_DAYS, MAX_EOL_ENTRIES, MAX_EOL_FILE_BYTES, MAX_EOL_NAME_BYTES, MAX_EOL_SOURCE_BYTES, MAX_EOL_YEAR, MICROS_PER_DAY,
    MIN_EOL_YEAR,
};
use crate::model::{EolCount, EolEntry, EolFinding, EolStage, EolTable, HostSystem, Package};
use core_config::parse::{open_regular, parse_document, read_text_capped};
use core_config::strict::{refuse, refuse_features, refuse_forbidden_bytes, Rules};
use serde::de::Error;
use serde::{Deserialize, Deserializer};
use std::collections::BTreeMap;
use std::path::Path;
use time::{Date, OffsetDateTime};


pub const EOL_RULES: Rules<'static> = Rules {
    list_key: "entries",
    invalid_text: "the document is not a valid table of end dates",
    allow_flow: false,
    show_line: false,
};


pub const SOURCE_PREFIX: &str = "https://";


/// A text only: YAML reads an unquoted `24.10` as the number 24.1, so anything it takes for a number is refused.
pub fn text_only<'de, Source: Deserializer<'de>>(source: Source) -> Result<String, Source::Error> {
    match serde_json::Value::deserialize(source)? {
        serde_json::Value::String(text) => Ok(text),
        _ => Err(Source::Error::custom("not a text, write the value in quotes")),
    }
}


/// 1 to `MAX_EOL_NAME_BYTES` of `[a-z0-9.-]`: the one grammar of the products and cycles of the table and of the systems it judges.
pub fn is_eol_name(text: &str) -> bool {
    (1..=MAX_EOL_NAME_BYTES).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'.' || byte == b'-')
}


pub fn is_source(text: &str) -> bool {
    text.len() <= MAX_EOL_SOURCE_BYTES
        && text
            .strip_prefix(SOURCE_PREFIX)
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|byte| byte.is_ascii_graphic()))
}


pub fn in_years(date: Date) -> bool {
    (MIN_EOL_YEAR..=MAX_EOL_YEAR).contains(&date.year())
}


/// The first field of an entry outside its bounds.
pub fn bad_field(entry: &EolEntry) -> Option<&'static str> {
    if !is_eol_name(&entry.product) {
        Some("product")
    } else if !is_eol_name(&entry.cycle) {
        Some("cycle")
    } else if !in_years(entry.end_date) {
        Some("end_date")
    } else if !is_source(&entry.source) {
        Some("source")
    } else {
        None
    }
}


/// The numbers of the first two entries of one product and cycle.
pub fn first_repeated(entries: &[EolEntry]) -> Option<(usize, usize)> {
    entries
        .iter()
        .enumerate()
        .try_fold(BTreeMap::new(), |mut seen, (index, entry)| {
            match seen.insert((entry.product.as_str(), entry.cycle.as_str()), index) {
                Some(first) => Err((first, index)),
                None => Ok(seen),
            }
        })
        .err()
}


/// Why the table is refused: the number of the entry and the field, never a text of the file.
pub fn table_problem(table: &EolTable) -> Option<String> {
    let bad_entry = table
        .entries
        .iter()
        .enumerate()
        .find_map(|(index, entry)| bad_field(entry).map(|field| (index, field)));
    if !in_years(table.checked) {
        Some(format!("checked is outside the years {MIN_EOL_YEAR} to {MAX_EOL_YEAR}"))
    } else if let Some((index, field)) = bad_entry {
        Some(format!("entries[{index}].{field} is outside its bounds"))
    } else {
        first_repeated(&table.entries).map(|(first, second)| format!("entries[{second}].cycle repeats the product and cycle of entries[{first}]"))
    }
}


/// Bytes, then YAML features, then the count of the entries, then the typed parse and the bounds of each field.
pub fn parse_eol_table(text: &str, file: &str) -> Result<EolTable, EolError> {
    refuse_forbidden_bytes(text, file)?;
    refuse_features(text, file, EOL_RULES)?;
    let count = parse_document::<EolCount>(text, file)?.entries.len();
    if count > MAX_EOL_ENTRIES {
        Err(EolError::TooMany { count, max: MAX_EOL_ENTRIES })
    } else {
        let table: EolTable = parse_document(text, file)?;
        match table_problem(&table) {
            Some(reason) => Err(EolError::Config(refuse(file, reason))),
            None => Ok(table),
        }
    }
}


/// One read of at most `MAX_EOL_FILE_BYTES` of a regular file.
pub fn load_eol_table(path: &Path) -> Result<EolTable, EolError> {
    let file = path.display().to_string();
    let text = read_text_capped(&mut open_regular(path, &file)?, &file, MAX_EOL_FILE_BYTES)?;
    parse_eol_table(&text, &file)
}


/// A package is on a cycle when its version equals the cycle or starts with `<cycle>.`; end of life starts on the end date itself.
pub fn eol_findings(packages: &[Package], table: &EolTable, today: Date) -> Vec<EolFinding> {
    let mut findings: Vec<EolFinding> = packages
        .iter()
        .flat_map(|package| {
            table
                .entries
                .iter()
                .filter(|entry| entry.product == package.name && on_cycle(&package.version, entry) && entry.end_date <= today)
                .map(|entry| EolFinding {
                    package: package.name.clone(),
                    installed_version: package.version.clone(),
                    ecosystem: package.ecosystem.clone(),
                    cycle: entry.cycle.clone(),
                    end_date: entry.end_date,
                })
        })
        .collect();
    findings.sort();
    findings.dedup();
    findings
}


fn on_cycle(version: &str, entry: &EolEntry) -> bool {
    version == entry.cycle || version.strip_prefix(entry.cycle.as_str()).is_some_and(|rest| rest.starts_with('.'))
}


/// The day number of a date, so that no arithmetic on dates can fail.
pub fn day_number(date: Date) -> i64 {
    i64::from(date.to_julian_day())
}


/// The UTC day of a clock reading.
pub fn day_of(now_micros: u64) -> i64 {
    day_number(OffsetDateTime::UNIX_EPOCH.date()) + (now_micros / MICROS_PER_DAY) as i64
}


/// `None` until `EOL_NOTICE_DAYS` before the end date.
pub fn stage_of(end_date: Date, today: i64) -> Option<EolStage> {
    let days_left = day_number(end_date) - today;
    if days_left <= EOL_URGENT_DAYS {
        Some(EolStage::Urgent)
    } else if days_left <= EOL_NOTICE_DAYS {
        Some(EolStage::Notice)
    } else {
        None
    }
}


/// The entries of a system; none when it is unknown to the table or when its text is outside the grammar.
pub fn entries_of<'a>(system: &HostSystem, entries: &'a [EolEntry]) -> Vec<&'a EolEntry> {
    if is_eol_name(&system.platform) && is_eol_name(&system.version) {
        entries
            .iter()
            .filter(|entry| entry.product == system.platform && on_cycle(&system.version, entry))
            .collect()
    } else {
        Vec::new()
    }
}
