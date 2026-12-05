//! Usage: ostyr-agent-enrol [--settings <file>] issue-code <tenant> [--ttl <minutes>], or ostyr-agent-enrol serve <module.yaml> <service.yaml>.


use agent_enrol::cli::{finish_code, run};
use agent_enrol::serve::{is_serve, run_service};
use core_config::main_helpers::{exit_code, stop_signals};
use std::io::{stderr, stdout};
use std::process::ExitCode;


#[tokio::main]
async fn main() -> std::io::Result<ExitCode> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if is_serve(&arguments) {
        let result = run_service(&arguments, stop_signals()?).await;
        exit_code(result.as_ref().err().map(|error| error as &dyn std::fmt::Display), None, &mut stderr())
    } else {
        let result = run(&arguments, &mut stdout()).await;
        finish_code(result, &mut stderr()).map(ExitCode::from)
    }
}
