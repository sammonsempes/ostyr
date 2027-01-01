//! The program that opened a decoy file: from `/proc` while it lives, else from the last starts the exec probe gave.

use crate::exec_path::{cut_text, read_program, PathEnv};
use ebpf_probes::record::{ExecRecord, FileRecord, FilenameStatus};
use serde_json::{json, Map, Value};
use std::collections::VecDeque;


/// The starts kept for a program that ended before its decoy record was read, the oldest out first.
pub const MAX_STARTS: usize = 4_096;


/// One start of the exec probe; no executable when the kernel gave no usable name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Start {
    pub pid: u32,
    pub monotonic_ns: u64,
    pub name: String,
    pub executable: Option<ProgramPath>,
}


/// An escaped path of at most `MAX_PATH_TEXT_BYTES`, and whether something of it is missing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProgramPath {
    pub text: String,
    pub cut: bool,
}


/// The last starts, in the order they came.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct StartTable {
    pub starts: VecDeque<Start>,
}


/// Where a program was found: its live process, or the record of its start, whose path is the typed name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProgramSource {
    Proc,
    Exec,
}


/// The program of one decoy line.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Program {
    pub name: String,
    pub executable: ProgramPath,
    pub source: ProgramSource,
}


/// What the programs of one drain are looked up in.
#[derive(Clone, Copy, Debug)]
pub struct ProgramReads<'starts> {
    pub env: PathEnv,
    pub boot_lead_ns: u64,
    pub starts: &'starts StartTable,
}


fn cut_path(text: &str, already_cut: bool) -> ProgramPath {
    let (kept, cut) = cut_text(text);
    ProgramPath {
        text: kept,
        cut: cut || already_cut,
    }
}


fn start_of(record: &ExecRecord) -> Start {
    let executable = match record.filename_status {
        FilenameStatus::Complete => Some(cut_path(&record.filename, false)),
        FilenameStatus::Cut => Some(cut_path(&record.filename, true)),
        FilenameStatus::ReadError | FilenameStatus::Unavailable => None,
    };
    Start {
        pid: record.pid,
        monotonic_ns: record.monotonic_ns,
        name: record.comm.clone(),
        executable,
    }
}


/// Adds the starts of one exec drain and forgets the oldest past `MAX_STARTS`.
pub fn note_starts(table: &mut StartTable, records: &[ExecRecord]) {
    table.starts.extend(records.iter().map(start_of));
    let over = table.starts.len().saturating_sub(MAX_STARTS);
    table.starts.drain(..over);
}


/// The latest start of a pid that is not after a time.
pub fn latest_start(table: &StartTable, pid: u32, monotonic_ns: u64) -> Option<&Start> {
    table
        .starts
        .iter()
        .filter(|start| start.pid == pid && start.monotonic_ns <= monotonic_ns)
        .max_by_key(|start| start.monotonic_ns)
}


/// The program of a file record, none when neither its process nor a start can tell.
pub fn program_of(reads: &ProgramReads, record: &FileRecord) -> Option<Program> {
    read_program(&reads.env, record.pid, record.monotonic_ns, reads.boot_lead_ns)
        .map(|(name, path)| Program {
            name,
            executable: cut_path(&path, false),
            source: ProgramSource::Proc,
        })
        .or_else(|| {
            let start = latest_start(reads.starts, record.pid, record.monotonic_ns)?;
            Some(Program {
                name: start.name.clone(),
                executable: start.executable.clone()?,
                source: ProgramSource::Exec,
            })
        })
}


/// The word of a source in `ostyr.file.program_source`.
pub fn source_name(source: ProgramSource) -> &'static str {
    match source {
        ProgramSource::Proc => "proc",
        ProgramSource::Exec => "exec",
    }
}


fn insert_all(event: &mut Value, pointer: &str, fields: Vec<(&str, Value)>) {
    event
        .pointer_mut(pointer)
        .and_then(Value::as_object_mut)
        .iter_mut()
        .for_each(|object: &mut &mut Map<String, Value>| object.extend(fields.iter().map(|(key, value)| ((*key).to_owned(), value.clone()))));
}


/// Adds the program to a file event with its source, or the mark that nobody could tell it.
pub fn with_program(mut event: Value, program: Option<&Program>) -> Value {
    match program {
        Some(found) => {
            let cut = found.executable.cut.then_some(("executable_cut", json!(1)));
            let named = [("name", json!(found.name)), ("executable", json!(found.executable.text))];
            insert_all(&mut event, "/process", named.into_iter().chain(cut).collect());
            insert_all(&mut event, "/ostyr/file", vec![("program_source", json!(source_name(found.source)))]);
        }
        None => insert_all(&mut event, "/ostyr/file", vec![("program_unread", json!(1))]),
    }
    event
}
