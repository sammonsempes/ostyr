use crate::limits::{
    AGE_MAX_SECONDS, AGE_MIN_SECONDS, DEADLINE_MAX_MS, DEADLINE_MIN_MS, MAX_NUMBER_DIGITS, MAX_PATH_BYTES, MAX_REQUEST_PATH_BYTES,
    MAX_SERVER_NAME_BYTES,
};
use crate::model::{Command, HttpsRequest, UsageError};
use rustls_pki_types::ServerName;
use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;


const MODE_TCP: &str = "tcp";


const MODE_HTTPS: &str = "https";


const MODE_FILE_AGE: &str = "file-age";


const DECIMAL_BASE: u64 = 10;


/// Parses the arguments after the program name; every refusal is the same `UsageError`.
pub fn parse_args(args: &[OsString]) -> Result<Command, UsageError> {
    let texts: Option<Vec<&str>> = args.iter().map(|argument| argument.to_str()).collect();
    match texts.as_deref() {
        Some([MODE_TCP, address, deadline]) => parse_tcp(address, deadline),
        Some([MODE_FILE_AGE, path, max_age]) => parse_file_age(path, max_age),
        Some([MODE_HTTPS, address, name, ca_file, path, deadline]) => parse_https(address, name, ca_file, path, deadline),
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


fn parse_https(address: &str, name: &str, ca_file: &str, path: &str, deadline: &str) -> Result<Command, UsageError> {
    let deadline_ms = parse_number(deadline, DEADLINE_MIN_MS, DEADLINE_MAX_MS)?;
    let socket = address.parse::<SocketAddr>().map_err(|_| UsageError)?;
    let server_name = parse_server_name(name)?;
    let ca_path = PathBuf::from(ca_file);
    let ca_acceptable = ca_file.len() <= MAX_PATH_BYTES && ca_path.is_absolute();
    let path_acceptable = is_request_path(path);
    (ca_acceptable && path_acceptable)
        .then(|| {
            Command::Https(HttpsRequest {
                address: socket,
                server_name,
                ca_file: ca_path,
                path: path.to_owned(),
                deadline: Duration::from_millis(deadline_ms),
            })
        })
        .ok_or(UsageError)
}


/// A DNS name or IP literal in `[a-z0-9.:-]`, no leading `-`, that rustls accepts.
pub fn parse_server_name(name: &str) -> Result<ServerName<'static>, UsageError> {
    let well_formed = !name.is_empty()
        && name.len() <= MAX_SERVER_NAME_BYTES
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b':' | b'-'));
    let accepted = well_formed.then(|| ServerName::try_from(name.to_owned())).ok_or(UsageError)?;
    accepted.map_err(|_| UsageError)
}


/// Starts with `/`, bytes 0x21 to 0x7E, bounded.
pub fn is_request_path(path: &str) -> bool {
    path.starts_with('/') && path.len() <= MAX_REQUEST_PATH_BYTES && path.bytes().all(|byte| byte.is_ascii_graphic())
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
