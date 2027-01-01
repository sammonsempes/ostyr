#![cfg(unix)]
use agent_linux::serve::run_service;
use core_config::main_helpers::checked_multi_thread_runtime as real_build;
use std::io;
use std::process::ExitCode;
use tokio::runtime::Runtime;


const REFUSAL: &str = "worker thread refused";


fn refusing(workers: usize) -> io::Result<Runtime> {
    Err(io::Error::new(io::ErrorKind::WouldBlock, format!("{REFUSAL} {workers}")))
}


#[test]
fn a_refused_worker_is_a_named_error_with_its_cause_and_a_failure_exit() -> Result<(), Box<dyn std::error::Error>> {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_service(Vec::new(), refusing, &mut out, &mut err);
    let text = String::from_utf8(err)?;
    assert_eq!(code, ExitCode::FAILURE);
    assert!(text.starts_with("ostyr-agent-linux: the runtime could not start its workers: "));
    assert!(text.contains(REFUSAL));
    assert!(!text.contains("usage:"));
    assert!(out.is_empty());
    Ok(())
}


#[test]
fn a_built_runtime_reaches_the_service_entry() -> Result<(), Box<dyn std::error::Error>> {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_service(Vec::new(), real_build, &mut out, &mut err);
    assert_eq!(code, ExitCode::FAILURE);
    assert_eq!(
        String::from_utf8(err)?,
        "ostyr-agent-linux: usage: ostyr-agent-linux <config.yaml> | ostyr-agent-linux rollback-check <absolute state directory> start|timer\n"
    );
    assert!(!String::from_utf8(out)?.contains("workers"));
    Ok(())
}
