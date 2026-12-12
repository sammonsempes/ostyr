use core_config::main_helpers::checked_multi_thread_runtime;
use passkey_enrol::entry::{run_binary, run_production, runtime_with};
use std::error::Error;
use std::io;
use tokio::runtime::Runtime;


const REFUSAL: &str = "worker thread refused";


const WORKERS_ASKED: usize = 3;


fn refusing(workers: usize) -> io::Result<Runtime> {
    Err(io::Error::new(io::ErrorKind::WouldBlock, format!("{REFUSAL} {workers}")))
}


#[test]
fn a_refused_worker_is_a_named_error_with_its_cause() -> Result<(), Box<dyn Error>> {
    let refused = runtime_with(refusing, WORKERS_ASKED).err().ok_or("a refusing build gave a runtime")?;
    assert!(refused.to_string().contains("could not start its workers"));
    assert_eq!(refused.source().map(ToString::to_string), Some(format!("{REFUSAL} {WORKERS_ASKED}")));
    Ok(())
}


#[test]
fn a_refused_worker_exits_one_with_the_named_text_before_any_work() -> Result<(), Box<dyn Error>> {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let arguments = ["issue".to_owned()];
    let code = run_binary(&arguments, refusing, WORKERS_ASKED, (&mut out, &mut err))?;
    assert_eq!(code, 1);
    assert!(out.is_empty());
    let text = String::from_utf8(err)?;
    assert!(text.contains("could not start its workers") && text.contains(REFUSAL), "{text}");
    Ok(())
}


#[test]
fn a_built_runtime_runs_the_command_mode() -> Result<(), Box<dyn Error>> {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_binary(&["issue".to_owned()], checked_multi_thread_runtime, WORKERS_ASKED, (&mut out, &mut err))?;
    assert_eq!(code, 1);
    assert!(!err.is_empty());
    assert!(!String::from_utf8(err)?.contains("could not start its workers"));
    Ok(())
}


#[test]
fn the_production_entry_builds_a_runtime_and_runs() -> Result<(), Box<dyn Error>> {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_production(&["issue".to_owned()], (&mut out, &mut err))?;
    assert_eq!(code, 1);
    Ok(())
}
