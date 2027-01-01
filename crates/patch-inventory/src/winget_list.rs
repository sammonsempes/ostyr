//! Installed software from the `winget list` text table: cells are cut at the header's column starts, never read by a word (crate notes).

use crate::error::{InventoryError, WingetError};
use crate::limits::{MAX_MALFORMED_NAMED, MAX_WINGET_LIST_ROWS};
use crate::model::{Limits, WingetSkip};
use crate::scan::{is_forbidden, read_input};
use crate::types::WingetSkipCounts;
use crate::validate::{is_software_id, is_winget_version};
use crate::winget::{
    bump, exit_status, header_starts, is_blank, is_cell_character, is_frame, is_header_character, is_padded_cell, is_separator, lines_of,
    split_marker, table_lines, CRLF, ELLIPSIS,
};
use std::collections::btree_map::Entry;
use std::collections::BTreeMap;
use std::io::Read;


pub const UNKNOWN_VERSION: &str = "Unknown";


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Starts {
    pub id: usize,
    pub version: usize,
    pub available: Option<usize>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Software {
    pub id: String,
    pub version: Option<String>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Graded {
    Item(Software),
    Skipped(WingetSkip),
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cells<'a> {
    pub name: &'a str,
    pub id: &'a str,
    pub version: &'a str,
    pub available: &'a str,
}


#[derive(Debug, Default)]
pub struct Built {
    pub items: BTreeMap<String, Software>,
    pub skipped: WingetSkipCounts,
    pub malformed_rows: Vec<usize>,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoftwareList {
    pub items: Vec<Software>,
    pub skipped: WingetSkipCounts,
    pub malformed_rows: Vec<usize>,
    pub preamble_lines: usize,
}


/// A complete `winget list` run: exit 0, one table, rows ending in CR LF with nothing after the last one; anything else is a named error.
pub fn parse_winget_list<Source: Read>(reader: Source, exit_code: i32, limits: &Limits) -> Result<SoftwareList, WingetError> {
    let buffer = read_input(reader, limits)?;
    exit_status(exit_code)?;
    let text = std::str::from_utf8(&buffer).map_err(|_| WingetError::Encoding)?;
    if lines_of(text).count() > limits.max_lines {
        Err(InventoryError::TooManyLines { limit: limits.max_lines })?;
    }
    let lines = table_lines(text)?;
    let separators: Vec<usize> = (0..lines.len()).filter(|index| is_separator(&lines, *index)).collect();
    match separators.as_slice() {
        [only] if text.ends_with(CRLF) => read_list(&lines, *only, limits),
        [_] => Err(WingetError::Unterminated),
        _ => Err(WingetError::NoTable),
    }
}


pub fn read_list(lines: &[&str], separator: usize, limits: &Limits) -> Result<SoftwareList, WingetError> {
    let header_index = separator.saturating_sub(1);
    let header = lines.get(header_index).map_or("", |line| *line);
    let dashes = lines.get(separator).map_or(0, |line| line.len());
    let starts = list_starts(header, dashes, limits)?;
    let rows = lines.get(separator + 1..).unwrap_or(&[]);
    if rows.len() > MAX_WINGET_LIST_ROWS {
        Err(WingetError::TooManyRows { limit: MAX_WINGET_LIST_ROWS })?;
    }
    if rows.iter().any(|line| is_blank(line)) {
        Err(WingetError::Unterminated)?;
    }
    let graded = rows
        .iter()
        .map(|line| classify_row(line, &starts, limits))
        .collect::<Result<Vec<Graded>, WingetError>>()?;
    let built = graded.into_iter().enumerate().fold(Built::default(), add_graded);
    let preamble = lines.get(..header_index).unwrap_or(&[]);
    Ok(SoftwareList {
        items: built.items.into_values().collect(),
        skipped: built.skipped,
        malformed_rows: built.malformed_rows,
        preamble_lines: preamble.iter().filter(|line| !is_blank(line) && !is_frame(line)).count(),
    })
}


pub fn list_starts(header: &str, dashes: usize, limits: &Limits) -> Result<Starts, WingetError> {
    let starts = header_starts(header, limits)?;
    match starts.as_slice() {
        [_, id, version] if dashes >= *version => Ok(Starts {
            id: *id,
            version: *version,
            available: None,
        }),
        [_, id, version, available] if dashes >= *available => Ok(Starts {
            id: *id,
            version: *version,
            available: Some(*available),
        }),
        _ => Err(WingetError::UnrecognisedLayout),
    }
}


pub fn split_chars(text: &str, count: usize) -> (&str, &str) {
    text.char_indices().nth(count).map_or((text, ""), |(offset, _)| text.split_at(offset))
}


pub fn cut_cells<'a>(line: &'a str, starts: &Starts) -> Cells<'a> {
    let (name, after_name) = split_chars(line, starts.id);
    let (id, after_id) = split_chars(after_name, starts.version - starts.id);
    let (version, available) = match starts.available {
        Some(available_start) => split_chars(after_id, available_start - starts.version),
        None => (after_id, ""),
    };
    Cells {
        name,
        id,
        version,
        available,
    }
}


/// A line shorter than the Version column, or with an empty Id cell, breaks the table: the whole run is refused.
pub fn classify_row(line: &str, starts: &Starts, limits: &Limits) -> Result<Graded, WingetError> {
    if line.len() > limits.max_line_bytes {
        Ok(Graded::Skipped(WingetSkip::LineTooLong))
    } else if line.chars().count() < starts.version {
        Err(WingetError::MalformedStructure)
    } else {
        let cells = cut_cells(line, starts);
        if is_blank(cells.id) {
            Err(WingetError::MalformedStructure)
        } else {
            Ok(grade_row(&cells, starts.available.is_some()))
        }
    }
}


pub fn is_name_character(character: char) -> bool {
    is_header_character(character) || character == ELLIPSIS
}


pub fn is_aligned(cells: &Cells, full: bool) -> bool {
    cells.name.ends_with(' ')
        && cells.name.chars().all(is_name_character)
        && is_padded_cell(cells.id)
        && !cells.version.starts_with(' ')
        && cells.version.ends_with(' ') == full
}


pub fn read_version(cell: &str) -> Option<Option<&str>> {
    let (marker, installed) = split_marker(cell);
    match (marker, installed) {
        (_, UNKNOWN_VERSION) => Some(None),
        (true, text) if is_winget_version(text) => Some(None),
        (false, text) if is_winget_version(text) => Some(Some(text)),
        _ => None,
    }
}


pub fn grade_row(cells: &Cells, full: bool) -> Graded {
    let tail = [cells.id, cells.version, cells.available];
    if cells.name.chars().any(is_forbidden) {
        Graded::Skipped(WingetSkip::ControlCharacters)
    } else if !is_aligned(cells, full) || !tail.iter().all(|cell| cell.chars().all(is_cell_character)) {
        Graded::Skipped(WingetSkip::Malformed)
    } else if tail.iter().any(|cell| cell.contains(ELLIPSIS)) {
        Graded::Skipped(WingetSkip::Truncated)
    } else {
        let id = cells.id.trim_matches(' ');
        match read_version(cells.version.trim_matches(' ')) {
            Some(version) if is_software_id(id) && (is_blank(cells.available) || is_winget_version(cells.available)) => Graded::Item(Software {
                id: id.to_string(),
                version: version.map(str::to_string),
            }),
            _ => Graded::Skipped(WingetSkip::Malformed),
        }
    }
}


pub fn add_graded(mut state: Built, (index, row): (usize, Graded)) -> Built {
    match row {
        Graded::Skipped(reason) => {
            if reason == WingetSkip::Malformed && state.malformed_rows.len() < MAX_MALFORMED_NAMED {
                state.malformed_rows.push(index);
            }
            bump(&mut state.skipped, reason);
        }
        Graded::Item(item) => {
            if item.version.is_none() {
                bump(&mut state.skipped, WingetSkip::UnknownInstalledVersion);
            }
            match state.items.entry(item.id.to_ascii_lowercase()) {
                Entry::Vacant(slot) => {
                    slot.insert(item);
                }
                Entry::Occupied(_) => bump(&mut state.skipped, WingetSkip::Duplicate),
            }
        }
    }
    state
}
