use crate::common::types::TestResult;
use core_config::error::WatchError;
use core_config::watch::watch_failure;
use notify::{Config, Error, ErrorKind};
use std::error::Error as StdError;
use std::io;


const WOULD_BLOCK_OS_CODE: i32 = 11;


const MARKER: &str = "planted-third-party-marker";


fn every_text(error: &WatchError) -> String {
    let causes: Vec<String> = std::iter::successors(error.source(), |cause: &&dyn StdError| (*cause).source())
        .map(|cause| format!("{cause} {cause:?}"))
        .collect();
    format!("{error}\n{error:?}\nsource present: {}\n{}", error.source().is_some(), causes.join("\n"))
}


#[test]
fn an_io_refusal_keeps_only_its_kind() -> TestResult {
    let failure = watch_failure(Error::io(io::Error::from_raw_os_error(WOULD_BLOCK_OS_CODE)));
    assert!(matches!(
        failure,
        WatchError::Unavailable {
            kind: io::ErrorKind::WouldBlock
        }
    ));
    let texts = every_text(&failure);
    assert!(texts.contains("the system refused a watcher resource (WouldBlock)"));
    ["os error", "Resource temporarily", "11"]
        .iter()
        .for_each(|text| assert!(!texts.contains(text), "{text}"));
    assert!(texts.contains("source present: false"));
    Ok(())
}


#[test]
fn an_io_error_with_planted_text_never_reaches_the_error() -> TestResult {
    let failure = watch_failure(Error::io(io::Error::other(MARKER)));
    assert!(!every_text(&failure).contains(MARKER));
    Ok(())
}


#[test]
fn a_generic_failure_is_fixed_text() -> TestResult {
    let failure = watch_failure(Error::generic(MARKER));
    assert!(matches!(failure, WatchError::Failed));
    assert!(!every_text(&failure).contains(MARKER));
    assert!(matches!(watch_failure(Error::new(ErrorKind::WatchStartFailed)), WatchError::Failed));
    Ok(())
}


#[test]
fn each_other_kind_has_its_own_variant() -> TestResult {
    assert!(matches!(watch_failure(Error::path_not_found()), WatchError::PathNotFound));
    assert!(matches!(watch_failure(Error::watch_not_found()), WatchError::WatchNotFound));
    assert!(matches!(watch_failure(Error::new(ErrorKind::MaxFilesWatch)), WatchError::TooManyWatches));
    assert!(matches!(
        watch_failure(Error::invalid_config(&Config::default())),
        WatchError::InvalidConfig
    ));
    Ok(())
}
