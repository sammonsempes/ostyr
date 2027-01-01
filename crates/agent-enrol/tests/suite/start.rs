use agent_enrol::start::run_main;
use std::error::Error;
use std::io::{Error as IoError, ErrorKind, Result as IoResult};
use std::process::ExitCode;
use tokio::runtime::Runtime;


fn refusing(_workers: usize) -> IoResult<Runtime> {
    Err(IoError::new(ErrorKind::WouldBlock, "worker thread refused"))
}


fn plain(workers: usize) -> IoResult<Runtime> {
    tokio::runtime::Builder::new_multi_thread().worker_threads(workers).enable_all().build()
}


#[test]
fn a_refused_runtime_is_a_named_error_and_exit_one() -> Result<(), Box<dyn Error>> {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_main(&["serve".to_string()], refusing, &mut out, &mut err)?;
    assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::FAILURE));
    assert_eq!(String::from_utf8(err)?, "cannot start the runtime: worker thread refused\n");
    assert!(out.is_empty());
    Ok(())
}


#[test]
fn a_built_runtime_runs_the_command() -> Result<(), Box<dyn Error>> {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_main(&[], plain, &mut out, &mut err)?;
    assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::FAILURE));
    assert!(String::from_utf8(err)?.starts_with("usage: ostyr-agent-enrol"));
    Ok(())
}
