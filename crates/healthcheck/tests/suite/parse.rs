use healthcheck::model::{Command, UsageError};
use healthcheck::parse::parse_args;
use std::ffi::OsString;
use std::io;
use std::time::Duration;


const OVER_PATH_LIMIT: usize = 4100;


const AT_PATH_LIMIT: usize = 4096;


const DEADLINE_MS: u64 = 2500;


const AGE_SECONDS: u64 = 90;


fn args(words: &[&str]) -> Vec<OsString> {
    words.iter().map(OsString::from).collect()
}


#[test]
fn tcp_and_file_age_parse() -> Result<(), UsageError> {
    let tcp = parse_args(&args(&["tcp", "127.0.0.1:7444", "2500"]))?;
    assert_eq!(
        tcp,
        Command::Tcp {
            address: "127.0.0.1:7444".parse().map_err(|_| UsageError)?,
            deadline: Duration::from_millis(DEADLINE_MS)
        }
    );
    let file = parse_args(&args(&["file-age", "/run/beat", "90"]))?;
    assert_eq!(
        file,
        Command::FileAge {
            path: "/run/beat".into(),
            max_age: Duration::from_secs(AGE_SECONDS)
        }
    );
    let v6 = parse_args(&args(&["tcp", "[::1]:80", "100"]))?;
    assert!(matches!(v6, Command::Tcp { .. }));
    Ok(())
}


#[test]
fn bounds_are_inclusive() -> io::Result<()> {
    assert!(parse_args(&args(&["tcp", "127.0.0.1:1", "100"])).is_ok());
    assert!(parse_args(&args(&["tcp", "127.0.0.1:1", "30000"])).is_ok());
    assert!(parse_args(&args(&["file-age", "/a", "1"])).is_ok());
    assert!(parse_args(&args(&["file-age", "/a", "86400"])).is_ok());
    Ok(())
}


#[test]
fn out_of_bounds_numbers_are_usage() -> io::Result<()> {
    let refused = [
        ["tcp", "127.0.0.1:1", "99"],
        ["tcp", "127.0.0.1:1", "30001"],
        ["tcp", "127.0.0.1:1", "99999"],
        ["tcp", "127.0.0.1:1", "000100000"],
        ["tcp", "127.0.0.1:1", ""],
        ["tcp", "127.0.0.1:1", "+500"],
        ["tcp", "127.0.0.1:1", "-500"],
        ["tcp", "127.0.0.1:1", "1e3"],
        ["file-age", "/a", "0"],
        ["file-age", "/a", "86401"],
        ["file-age", "/a", "-1"],
        ["file-age", "/a", "123456"],
    ];
    refused
        .iter()
        .for_each(|case| assert_eq!(parse_args(&args(case)), Err(UsageError), "{case:?}"));
    Ok(())
}


#[test]
fn bad_shape_is_usage() -> io::Result<()> {
    let refused: &[&[&str]] = &[
        &[],
        &["tcp"],
        &["tcp", "127.0.0.1:1"],
        &["tcp", "127.0.0.1:1", "500", "x"],
        &["ping", "127.0.0.1:1", "500"],
        &["tcp", "localhost:80", "500"],
        &["tcp", "127.0.0.1", "500"],
        &["file-age", "/a"],
        &["-x", "/a", "5"],
    ];
    refused
        .iter()
        .for_each(|case| assert_eq!(parse_args(&args(case)), Err(UsageError), "{case:?}"));
    Ok(())
}


#[test]
fn relative_and_leading_dash_paths_are_usage() -> io::Result<()> {
    assert_eq!(parse_args(&args(&["file-age", "run/beat", "5"])), Err(UsageError));
    assert_eq!(parse_args(&args(&["file-age", "-beat", "5"])), Err(UsageError));
    assert_eq!(parse_args(&args(&["file-age", "", "5"])), Err(UsageError));
    Ok(())
}


#[test]
fn path_length_is_bounded() -> io::Result<()> {
    let at_limit = format!("/{}", "a".repeat(AT_PATH_LIMIT - 1));
    let over = format!("/{}", "a".repeat(OVER_PATH_LIMIT));
    assert!(parse_args(&args(&["file-age", &at_limit, "5"])).is_ok());
    assert_eq!(parse_args(&args(&["file-age", &over, "5"])), Err(UsageError));
    Ok(())
}


#[cfg(unix)]
#[test]
fn non_utf8_argument_is_usage() -> io::Result<()> {
    use std::os::unix::ffi::OsStringExt;
    const INVALID_BYTE: u8 = 255;
    let bad = OsString::from_vec(vec![b'/', INVALID_BYTE]);
    let in_path = vec![OsString::from("file-age"), bad.clone(), OsString::from("5")];
    let in_mode = vec![bad.clone(), OsString::from("/a"), OsString::from("5")];
    let in_number = vec![OsString::from("tcp"), OsString::from("127.0.0.1:1"), bad];
    assert_eq!(parse_args(&in_path), Err(UsageError));
    assert_eq!(parse_args(&in_mode), Err(UsageError));
    assert_eq!(parse_args(&in_number), Err(UsageError));
    Ok(())
}
