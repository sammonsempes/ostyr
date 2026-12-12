use crate::common::types::TestResult;
use core_config::main_helpers::checked_multi_thread_runtime as real_build;
use hunt_packs::error::RuntimeError;
use hunt_packs::serve::{run_hunt, runtime_with};
use std::error::Error;
use std::io;
use tokio::runtime::Runtime;


const REFUSAL: &str = "worker thread refused";


const WORKERS_ASKED: usize = 2;


fn refusing(workers: usize) -> io::Result<Runtime> {
    Err(io::Error::new(io::ErrorKind::WouldBlock, format!("{REFUSAL} {workers}")))
}


#[test]
fn a_refused_worker_is_a_named_error_with_its_cause() -> TestResult {
    let refused = runtime_with(refusing).err().ok_or("a refusing build gave a runtime")?;
    let RuntimeError::Refused(cause) = &refused;
    assert_eq!(cause.kind(), io::ErrorKind::WouldBlock);
    assert!(refused.to_string().contains("could not start its workers"));
    assert!(refused
        .source()
        .map(ToString::to_string)
        .ok_or("no source")?
        .contains(&format!("{REFUSAL} {WORKERS_ASKED}")));
    Ok(())
}


#[test]
fn the_service_stops_on_a_refused_worker_before_any_other_work() -> TestResult {
    let failure = run_hunt(&[], refusing).err().ok_or("the service ran on a refused runtime")?;
    assert!(failure.to_string().contains("could not start its workers"));
    Ok(())
}


#[test]
fn a_built_runtime_runs_the_service() -> TestResult {
    let failure = run_hunt(&[], real_build).err().ok_or("the service ran without a settings file")?;
    assert!(failure.to_string().contains("usage"));
    Ok(())
}
