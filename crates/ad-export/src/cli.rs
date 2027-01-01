//! The harness command line used by the live proof: `ad_export <hook> [parameter] [deadline_millis]` runs one hook in an isolated child.

use crate::child::child_main;
use crate::error::{ChildError, CliError, EntryError};
use crate::isolate::{default_isolation_from, run_isolated, Isolation, Limits, CHILD_ARGUMENT, DEADLINE_MILLIS};
use crate::request::Request;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::time::Duration;


pub const DEFAULT_PARAMETER: &str = "0";


pub const EXIT_OUTCOME_FAILED: u8 = 1;


pub const EXIT_USAGE: u8 = 2;


pub const DEADLINE_ARGUMENT: usize = 2;


pub const NOTE_ARGUMENT: usize = 3;


pub const DEFAULT_NOTE: &str = "";


pub fn number(parameter: &str) -> Result<u64, CliError> {
    parameter.parse::<u64>().or(Err(CliError::Usage))
}


pub fn exit_code(parameter: &str) -> Result<u8, CliError> {
    number(parameter).and_then(|code| u8::try_from(code).or(Err(CliError::Usage)))
}


/// The hook named on the command line with its parameter (text for `echo`, a number for the others that take one).
pub fn parse_request(name: &str, parameter: &str, note: &str) -> Result<Request, CliError> {
    match name {
        "echo" => Ok(Request::Echo { text: parameter.to_owned() }),
        "overflow" => Ok(Request::Overflow),
        "garbage" => Ok(Request::Garbage),
        "panic" => Ok(Request::Panic),
        "memory" => number(parameter).map(|bytes| Request::Memory { bytes }),
        "hang" => number(parameter).map(|millis| Request::Hang {
            millis,
            note: note.to_owned(),
        }),
        "flood" => number(parameter).map(|bytes| Request::Flood { bytes }),
        "exit" => exit_code(parameter).map(|code| Request::Exit { code }),
        _ => Err(CliError::Usage),
    }
}


pub fn parse_arguments(arguments: &[String]) -> Result<(Request, Limits), CliError> {
    let name = arguments.first().ok_or(CliError::Usage)?;
    let parameter = arguments.get(1).map_or(DEFAULT_PARAMETER, String::as_str);
    let note = arguments.get(NOTE_ARGUMENT).map_or(DEFAULT_NOTE, String::as_str);
    let request = parse_request(name, parameter, note)?;
    let millis = arguments.get(DEADLINE_ARGUMENT).map_or(Ok(DEADLINE_MILLIS), |text| number(text))?;
    Ok((
        request,
        Limits {
            deadline: Duration::from_millis(millis),
            ..Limits::default()
        },
    ))
}


/// Runs the hook and writes one outcome line: `ok <text>`, `child_failed`, `child_unwaitable`, `timeout` or `program_refused`; the exit code tells them apart.
pub fn run_cli(arguments: &[String], out: &mut dyn Write, isolation: &Isolation) -> io::Result<u8> {
    match parse_arguments(arguments) {
        Err(usage) => writeln!(out, "{usage}").map(|()| EXIT_USAGE),
        Ok((request, limits)) => match run_isolated(isolation, &limits, &request) {
            Ok(reply) => writeln!(out, "ok {}", reply.text).map(|()| 0),
            Err(ChildError::Failed) => writeln!(out, "child_failed").map(|()| EXIT_OUTCOME_FAILED),
            Err(ChildError::Timeout) => writeln!(out, "timeout").map(|()| EXIT_OUTCOME_FAILED),
            Err(ChildError::Unwaitable) => writeln!(out, "child_unwaitable").map(|()| EXIT_OUTCOME_FAILED),
            Err(ChildError::Program) => writeln!(out, "program_refused").map(|()| EXIT_OUTCOME_FAILED),
        },
    }
}


/// The binary's whole logic: the child entry with the child argument, else one hook run by `current` (this executable) under `prlimit`.
pub fn entry(arguments: &[String], current: io::Result<PathBuf>, streams: (&mut dyn Read, &mut dyn Write)) -> Result<u8, EntryError> {
    let (input, output) = streams;
    if arguments.first().map(String::as_str) == Some(CHILD_ARGUMENT) {
        Ok(child_main(input, output))
    } else {
        let isolation = default_isolation_from(current)?;
        Ok(run_cli(arguments, output, &isolation)?)
    }
}
