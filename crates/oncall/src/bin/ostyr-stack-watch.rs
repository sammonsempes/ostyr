//! Usage: ostyr-stack-watch <settings.yaml> <state.json> <webhook-dir>.


use oncall::stack_docker::production_tools;
use oncall::stack_run::{watch, watch_log, UPTIME_FILE};
use oncall::transport::send_one;
use std::error::Error;
use std::path::Path;
use std::process::ExitCode;
use std::time::SystemTime;


fn main() -> Result<ExitCode, Box<dyn Error>> {
    tracing::subscriber::set_global_default(watch_log())?;
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    Ok(ExitCode::from(watch(
        &arguments,
        &production_tools(),
        Path::new(UPTIME_FILE),
        SystemTime::now,
        send_one,
    )))
}
