use healthcheck::model::{Command, UsageError};
use healthcheck::parse::parse_args;
use std::ffi::OsString;
use std::time::Duration;


const NAME_MAX: usize = 253;


const PATH_MAX: usize = 256;


const OVER_PATH_LIMIT: usize = 4100;


const DEADLINE_MS: u64 = 2500;


fn args(words: &[&str]) -> Vec<OsString> {
    words.iter().map(OsString::from).collect()
}


fn https_args(address: &str, name: &str, ca: &str, path: &str, deadline: &str) -> Vec<OsString> {
    args(&["https", address, name, ca, path, deadline])
}


#[test]
fn https_parses_and_refuses_each_bad_field() -> Result<(), UsageError> {
    let parsed = parse_args(&https_args("127.0.0.1:8443", "platform", "/ca.pem", "/health", "2500"))?;
    assert!(matches!(parsed, Command::Https(ref request) if request.path == "/health" && request.deadline == Duration::from_millis(DEADLINE_MS)));
    assert!(parse_args(&https_args("[::1]:8443", "::1", "/ca.pem", "/health", "2500")).is_ok());
    let long_name = "a".repeat(NAME_MAX + 1);
    let long_path = format!("/{}", "a".repeat(PATH_MAX));
    let long_ca = format!("/{}", "a".repeat(OVER_PATH_LIMIT));
    let bad = [
        https_args("localhost:8443", "platform", "/ca.pem", "/health", "2500"),
        https_args("127.0.0.1:8443", "Platform", "/ca.pem", "/health", "2500"),
        https_args("127.0.0.1:8443", "", "/ca.pem", "/health", "2500"),
        https_args("127.0.0.1:8443", "-x", "/ca.pem", "/health", "2500"),
        https_args("127.0.0.1:8443", "a b", "/ca.pem", "/health", "2500"),
        https_args("127.0.0.1:8443", "a..b", "/ca.pem", "/health", "2500"),
        https_args("127.0.0.1:8443", &long_name, "/ca.pem", "/health", "2500"),
        https_args("127.0.0.1:8443", "platform", "ca.pem", "/health", "2500"),
        https_args("127.0.0.1:8443", "platform", &long_ca, "/health", "2500"),
        https_args("127.0.0.1:8443", "platform", "/ca.pem", "health", "2500"),
        https_args("127.0.0.1:8443", "platform", "/ca.pem", "/a b", "2500"),
        https_args("127.0.0.1:8443", "platform", "/ca.pem", "/a\r\nb", "2500"),
        https_args("127.0.0.1:8443", "platform", "/ca.pem", &long_path, "2500"),
        https_args("127.0.0.1:8443", "platform", "/ca.pem", "/health", "99"),
        https_args("127.0.0.1:8443", "platform", "/ca.pem", "/health", "30001"),
        args(&["https", "127.0.0.1:8443", "platform", "/ca.pem", "/health"]),
    ];
    assert!(bad.iter().all(|arguments| parse_args(arguments) == Err(UsageError)));
    Ok(())
}
