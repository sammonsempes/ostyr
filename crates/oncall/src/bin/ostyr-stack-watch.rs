//! Usage: ostyr-stack-watch <settings.yaml> <state.json> <webhook-dir>.


use oncall::stack_docker::production_tools;
use oncall::stack_run::{watch, UPTIME_FILE};
use oncall::transport::send_one;
use std::error::Error;
use std::io::stderr;
use std::path::Path;
use std::process::ExitCode;


fn main() -> Result<ExitCode, Box<dyn Error>> {
    tracing::subscriber::set_global_default(tracing_subscriber::fmt().with_writer(stderr).with_ansi(false).finish())?;
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    Ok(ExitCode::from(watch(&arguments, &production_tools(), Path::new(UPTIME_FILE), send_one)))
}
