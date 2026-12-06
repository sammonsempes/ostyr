use crate::limits::{AGE_MAX_SECONDS, AGE_MIN_SECONDS, DEADLINE_MAX_MS, DEADLINE_MIN_MS, MAX_NUMBER_DIGITS, MAX_PATH_BYTES};
use crate::model::{Command, UsageError};
use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;


const MODE_TCP: &str = "tcp";


const MODE_FILE_AGE: &str = "file-age";


const DECIMAL_BASE: u64 = 10;


/// Parses the arguments after the program name; every refusal is the same `UsageError`.
pub fn parse_args(args: &[OsString]) -> Result<Command, UsageError> {
    let texts: Option<Vec<&str>> = args.iter().map(|argument| argument.to_str()).collect();
    match texts.as_deref() {
        Some([MODE_TCP, address, deadline]) => parse_tcp(address, deadline),
        Some([MODE_FILE_AGE, path, max_age]) => parse_file_age(path, max_age),
        _ => Err(UsageError),
    }
}


fn parse_tcp(address: &str, deadline: &str) -> Result<Command, UsageError> {
    let deadline_ms = parse_number(deadline, DEADLINE_MIN_MS, DEADLINE_MAX_MS)?;
    let parsed = address.parse::<SocketAddr>().map_err(|_| UsageError)?;
    Ok(Command::Tcp {
        address: parsed,
        deadline: Duration::from_millis(deadline_ms),
    })
}


fn parse_file_age(path: &str, max_age: &str) -> Result<Command, UsageError> {
    let seconds = parse_number(max_age, AGE_MIN_SECONDS, AGE_MAX_SECONDS)?;
    let path_buf = PathBuf::from(path);
    let acceptable = path.len() <= MAX_PATH_BYTES && path_buf.is_absolute();
    acceptable
        .then_some(Command::FileAge {
            path: path_buf,
            max_age: Duration::from_secs(seconds),
        })
        .ok_or(UsageError)
}


fn parse_number(text: &str, minimum: u64, maximum: u64) -> Result<u64, UsageError> {
    let well_formed = !text.is_empty() && text.len() <= MAX_NUMBER_DIGITS && text.bytes().all(|byte| byte.is_ascii_digit());
    let value = well_formed.then(|| text.bytes().fold(0, accumulate_digit)).ok_or(UsageError)?;
    (minimum..=maximum).contains(&value).then_some(value).ok_or(UsageError)
}


fn accumulate_digit(accumulated: u64, digit: u8) -> u64 {
    accumulated * DECIMAL_BASE + u64::from(digit - b'0')
}
