#[path = "support/types.rs"]
mod types;


use core_config::main_helpers::checked_multi_thread_runtime as real_build;
use std::error::Error;
use std::future::ready;
use std::io;
use std::process::{Command, Stdio};
use tokio::runtime::Runtime;
use types::TestResult;
use web_ui::error::RuntimeError;
use web_ui::serve::{run_web_ui, runtime_with};
use web_ui::types::InterruptWait;


const REFUSAL: &str = "worker thread refused";


const PROGRAM: &str = env!("CARGO_BIN_EXE_ostyr-web-ui");


fn ready_signals() -> io::Result<InterruptWait> {
    Ok(Box::pin(ready(Ok(()))))
}


fn refusing(workers: usize) -> io::Result<Runtime> {
    Err(io::Error::new(io::ErrorKind::WouldBlock, format!("{REFUSAL} {workers}")))
}


#[test]
fn a_refused_worker_is_a_named_error_with_its_cause() -> TestResult {
    let refused = runtime_with(refusing).err().ok_or("a refusing build gave a runtime")?;
    let RuntimeError::Refused(cause) = &refused;
    assert_eq!(cause.kind(), io::ErrorKind::WouldBlock);
    assert!(refused.to_string().contains("could not start its workers"));
    assert!(refused.source().map(ToString::to_string).ok_or("no source")?.contains(REFUSAL));
    Ok(())
}


#[test]
fn the_service_stops_on_a_refused_worker_before_any_other_work() -> TestResult {
    let failure = run_web_ui(&[String::from("/nonexistent/web-ui.yaml")], ready_signals, refusing)
        .err()
        .ok_or("the service ran on a refused runtime")?;
    assert!(failure.to_string().contains("could not start its workers"));
    assert!(failure.downcast_ref::<RuntimeError>().is_some());
    Ok(())
}


/// The records of `tungstenite` and `axum` go through `log` and hold terminal bytes: no bridge may carry them to our log.
#[test]
fn the_service_bridges_no_log_record() -> TestResult {
    let failure = run_web_ui(&[String::from("/nonexistent/web-ui.yaml")], ready_signals, real_build)
        .err()
        .ok_or("the service ran without its settings")?;
    assert!(failure.to_string().contains("web-ui.yaml"), "{failure}");
    assert!(tracing::dispatcher::has_been_set(), "the service has installed its own log");
    assert_eq!(log::max_level(), log::LevelFilter::Off);
    Ok(())
}


#[test]
fn a_built_runtime_runs_the_service() -> TestResult {
    let failure = run_web_ui(&[], ready_signals, real_build)
        .err()
        .ok_or("the service ran without a settings file")?;
    assert!(failure.to_string().contains("usage"));
    assert!(failure.downcast_ref::<RuntimeError>().is_none());
    Ok(())
}


#[test]
fn the_binary_exits_non_zero_with_usage_when_it_has_no_settings_file() -> TestResult {
    let output = Command::new(PROGRAM).stdin(Stdio::null()).output()?;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8(output.stderr)?.contains("usage"));
    Ok(())
}
