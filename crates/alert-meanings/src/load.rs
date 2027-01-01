//! One bounded read of a regular file, a walk over its YAML events, then the typed parse and the checks.

use crate::check::check_document;
use crate::limits::{INVALID_SYNTAX, MAX_ENTRIES, MAX_FILE_BYTES};
use crate::model::{Document, Meanings};
use core_config::error::ConfigError;
#[cfg(not(unix))]
use core_config::parse::NOT_REGULAR_REASON;
use core_config::parse::{open_regular, parse_document, read_text_capped};
use core_config::strict::{refuse, walk_step_with, Rules, Walk, START};
#[cfg(unix)]
use rustix::fs::{open, Mode, OFlags};
use serde_saphyr::granit_parser::{Event, Parser, ScanError, Span};
use std::fs::File;
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::path::Path;


pub const RULES: Rules<'static> = Rules {
    list_key: "entries",
    invalid_text: INVALID_SYNTAX,
    allow_flow: false,
    show_line: false,
};


/// One event of `core_config::strict::refuse_features`, plus the count of the entries, so the walk stops at the first one too many.
pub fn scan_step(walk: Walk, item: Result<(Event<'_>, Span), ScanError>, text: &str, file: &str) -> Result<Walk, ConfigError> {
    let next = walk_step_with(walk, item, text, file, RULES, false)?;
    if next.entries > MAX_ENTRIES {
        Err(refuse(file, format!("entries must hold at most {MAX_ENTRIES} entries")))
    } else {
        Ok(next)
    }
}


/// Tags, anchors, aliases, merge keys, escapes, block scalars, flow collections and an entry too many are refused before any typed value is built.
pub fn parse_meanings(text: &str, file: &str) -> Result<Meanings, ConfigError> {
    Parser::new_from_str(text).try_fold(START, |walk, item| scan_step(walk, item, text, file))?;
    let document: Document = parse_document(text, file)?;
    check_document(&document).map_err(|reason| refuse(file, reason))?;
    Ok(Meanings { entries: document.entries })
}


/// The path is anchored with `O_NOFOLLOW` and `open_regular` judges and reads through that handle: a link is not a regular file, a FIFO never waits.
#[cfg(unix)]
pub fn open_unlinked(path: &Path, file: &str) -> Result<File, ConfigError> {
    let anchor = open(path, OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty()).map_err(|errno| ConfigError::Io {
        file: file.to_owned(),
        source: errno.into(),
    })?;
    open_regular(Path::new(&format!("/proc/self/fd/{}", anchor.as_raw_fd())), file)
}


#[cfg(not(unix))]
pub fn open_unlinked(path: &Path, file: &str) -> Result<File, ConfigError> {
    if std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_symlink()) {
        Err(refuse(file, NOT_REGULAR_REASON.to_owned()))
    } else {
        open_regular(path, file)
    }
}


/// The text of the file, to be parsed and digested by a reader that must see a change.
pub fn read_meanings(path: &Path) -> Result<String, ConfigError> {
    let file = path.display().to_string();
    let mut handle = open_unlinked(path, &file)?;
    read_text_capped(&mut handle, &file, MAX_FILE_BYTES)
}


/// The bytes read once are the bytes parsed; every error names the file, and the entry and field when there is one, never a text of the table.
pub fn load_meanings(path: &Path) -> Result<Meanings, ConfigError> {
    read_meanings(path).and_then(|text| parse_meanings(&text, &path.display().to_string()))
}
