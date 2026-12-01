//! Usage: ostyr-vuln <service.yaml>.


use core_config::main_helpers::stop_signals;
use std::io::stderr;
use std::process::ExitCode;
use vuln_match::serve::{exit_with, run};


#[tokio::main(flavor = "current_thread")]
async fn main() -> std::io::Result<ExitCode> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let result = run(&arguments, stop_signals()?).await;
    exit_with(&result, &mut stderr())
}
