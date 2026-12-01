#[path = "common/types.rs"]
mod types;


use core_config::main_helpers::install_logging;
use std::future::pending;
use types::TestResult;
use vuln_match::serve::{run, ServeError};
use vuln_match::types::InterruptWait;


#[tokio::test]
async fn a_second_logging_install_is_a_named_start_error() -> TestResult {
    let interrupt: InterruptWait = Box::pin(pending());
    assert!(install_logging(&[]).is_ok());
    let arguments = ["service.yaml".to_owned()];
    let error = run(&arguments, interrupt).await.err();
    assert!(matches!(error, Some(ServeError::Failed(_))));
    Ok(())
}
