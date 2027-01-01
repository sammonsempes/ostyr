mod common;


use common::types::TestResult;
use core_config::main_helpers::checked_multi_thread_runtime as real_build;
use event_gateway::error::GatewayError;
use event_gateway::serve::{run_service, USAGE};
use std::io;
use tokio::runtime::Runtime;


const REFUSAL: &str = "worker thread refused";


fn refusing(workers: usize) -> io::Result<Runtime> {
    Err(io::Error::new(io::ErrorKind::WouldBlock, format!("{REFUSAL} {workers}")))
}


#[test]
fn a_refused_worker_is_a_named_error_with_its_cause() -> TestResult {
    let failure = run_service(&[], refusing).err().ok_or("the service ran on a refused runtime")?;
    let named = failure.downcast_ref::<GatewayError>().ok_or("not a gateway error")?;
    assert!(matches!(named, GatewayError::Runtime(cause) if cause.kind() == io::ErrorKind::WouldBlock));
    assert!(failure.to_string().contains("could not start its workers"));
    assert!(failure.source().map(ToString::to_string).ok_or("no source")?.contains(REFUSAL));
    Ok(())
}


#[test]
fn a_built_runtime_runs_the_service() -> TestResult {
    let failure = run_service(&[], real_build).err().ok_or("the service ran without files")?;
    assert_eq!(failure.to_string(), USAGE);
    Ok(())
}
