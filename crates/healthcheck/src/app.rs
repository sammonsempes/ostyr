use crate::https::check_https;
use crate::limits::{STATUS_FAILED, STATUS_OK};
use crate::model::{Command, Outcome};
use crate::parse::parse_args;
use crate::probe::{check_file_age, check_tcp};
use crate::types::{ConnectFn, NowFn, StatFn};
use std::ffi::OsString;
use std::io::Write;


/// Parses and runs one probe with injected connect, stat and clock.
pub fn run(args: &[OsString], connect: ConnectFn, stat: StatFn, now: NowFn) -> Outcome {
    match parse_args(args) {
        Ok(Command::Tcp { address, deadline }) => check_tcp(&address, deadline, connect),
        Ok(Command::FileAge { path, max_age }) => check_file_age(&path, max_age, now, stat),
        Ok(Command::Https(request)) => check_https(&request),
        Err(_) => Outcome::Usage,
    }
}


pub fn exit_status(outcome: &Outcome) -> u8 {
    match outcome {
        Outcome::Ok => STATUS_OK,
        _ => STATUS_FAILED,
    }
}


/// Prints the one fixed line and returns the exit status: 0 healthy, 1 anything else.
pub fn report(outcome: &Outcome, out: &mut dyn Write) -> u8 {
    match writeln!(out, "{outcome}") {
        Ok(()) => exit_status(outcome),
        Err(error) => {
            let kind = error.kind();
            tracing::warn!("stdout write failed: {kind:?}");
            STATUS_FAILED
        }
    }
}
