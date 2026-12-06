use crate::error::StoreError;
use crate::model::Sequences;
use crate::types::SaveFn;
use atomicwrites::{AllowOverwrite, AtomicFile, Error as AtomicError};
use core_audit::log::{check_private, owner_only};
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};


pub const ROUTINE_LABEL: &str = "routine";


pub const SENSITIVE_LABEL: &str = "sensitive";


pub const FLOOR_LABEL: &str = "floor";


pub fn parse_number(path: &Path, text: &str) -> Result<u64, StoreError> {
    text.parse::<u64>().map_err(|source| StoreError::Corrupt {
        path: path.to_path_buf(),
        source,
    })
}


/// One number is the old single-sequence file, read as both classes; otherwise `routine <n> sensitive <n>` with an optional `floor <t>`.
pub fn parse_sequences(path: &Path, text: &str) -> Result<Sequences, StoreError> {
    let words: Vec<&str> = text.split_whitespace().collect();
    match words.as_slice() {
        [both] => parse_number(path, both).map(|sequence| Sequences {
            routine: sequence,
            sensitive: sequence,
            floor: 0,
        }),
        [ROUTINE_LABEL, routine, SENSITIVE_LABEL, sensitive] => Ok(Sequences {
            routine: parse_number(path, routine)?,
            sensitive: parse_number(path, sensitive)?,
            floor: 0,
        }),
        [ROUTINE_LABEL, routine, SENSITIVE_LABEL, sensitive, FLOOR_LABEL, floor] => Ok(Sequences {
            routine: parse_number(path, routine)?,
            sensitive: parse_number(path, sensitive)?,
            floor: parse_number(path, floor)?,
        }),
        _ => Err(StoreError::Layout { path: path.to_path_buf() }),
    }
}


/// A missing file is a fresh agent (0, flagged absent by the same read); an unreadable or corrupt one is an error, never 0.
pub fn load_sequences(path: &Path) -> Result<(Sequences, bool), StoreError> {
    match fs::read_to_string(path) {
        Ok(text) => parse_sequences(path, &text).map(|sequences| (sequences, false)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok((Sequences::default(), true)),
        Err(source) => Err(StoreError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}


/// A missing file is fine; an existing one must grant nothing to group or other (Windows: no check, ACLs are the deployment's job).
pub fn check_state_private(path: &Path) -> Result<(), StoreError> {
    match File::open(path) {
        Ok(file) => check_private(&file).map_err(|source| StoreError::Insecure {
            path: path.to_path_buf(),
            source,
        }),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(source) => Err(StoreError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}


/// `atomicwrites` with the temporary file created 0600 on Unix: temp file in the same directory, fsync, rename, then fsync of the directory on Unix and `MoveFileExW` with write-through on Windows.
pub fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    owner_only(options.write(true).create(true).truncate(true));
    options
}


/// The one line a save writes: the floor is written only when it is set, so a never-reset file keeps its old form.
pub fn sequences_line(sequences: &Sequences) -> String {
    let base = format!("{ROUTINE_LABEL} {} {SENSITIVE_LABEL} {}", sequences.routine, sequences.sensitive);
    if sequences.floor == 0 {
        base
    } else {
        format!("{base} {FLOOR_LABEL} {}", sequences.floor)
    }
}


pub fn save_sequences(path: &Path, sequences: &Sequences) -> io::Result<()> {
    AtomicFile::new(path, AllowOverwrite)
        .write_with_options(|file| writeln!(file, "{}", sequences_line(sequences)), private_options())
        .map_err(|failure| match failure {
            AtomicError::Internal(error) | AtomicError::User(error) => error,
        })
}


pub fn file_saver(path: PathBuf) -> Box<SaveFn> {
    Box::new(move |sequences| save_sequences(&path, sequences))
}
