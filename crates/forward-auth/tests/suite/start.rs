use crate::types::TestResult;
use forward_auth::serve::run_service;
use forward_auth::serve_error::ServeError;
use forward_auth::start::{dispatch, run_main};
use std::io::{Error as IoError, ErrorKind, Result as IoResult};
use std::process::ExitCode;
use tokio::runtime::Runtime;


fn refusing(_workers: usize) -> IoResult<Runtime> {
    Err(IoError::new(ErrorKind::WouldBlock, "worker thread refused"))
}


#[test]
fn a_refused_runtime_is_a_named_error_and_exit_one() -> TestResult {
    let mut err = Vec::new();
    let code = run_main(&[], refusing, &mut err)?;
    assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::FAILURE));
    assert_eq!(String::from_utf8(err)?, "cannot start the runtime: worker thread refused\n");
    Ok(())
}


#[tokio::test]
async fn the_service_installs_its_log_once_and_a_second_install_is_a_named_error() -> TestResult {
    let first = run_service(&[], Box::pin(std::future::pending())).await;
    assert!(matches!(first, Err(ServeError::Usage)));
    let second = run_service(&[], Box::pin(std::future::pending())).await;
    assert!(matches!(second, Err(ServeError::Subscriber(_))));
    Ok(())
}


fn refusing_stop() -> IoResult<core_config::types::InterruptWait> {
    Err(IoError::new(ErrorKind::PermissionDenied, "signals refused"))
}


#[tokio::test]
async fn a_stop_signal_that_cannot_be_registered_is_a_named_error_and_exit_one() -> TestResult {
    let mut err = Vec::new();
    let code = dispatch(&[], &mut err, refusing_stop).await?;
    assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::FAILURE));
    assert_eq!(String::from_utf8(err)?, "signals refused\n");
    Ok(())
}
