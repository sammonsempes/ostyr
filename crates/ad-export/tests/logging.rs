#![cfg(target_os = "linux")]
#[path = "common/types.rs"]
mod types;


use ad_export::error::ServiceError;
use ad_export::serve::start_logging;
use types::TestResult;


#[test]
fn logging_starts_once_and_a_second_start_is_a_named_error() -> TestResult {
    start_logging()?;
    let again = start_logging();
    assert!(matches!(again, Err(ServiceError::Logging)));
    assert_eq!(again.err().map(|error| error.to_string()), Some("logging could not start".to_owned()));
    Ok(())
}
