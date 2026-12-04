//! Usage: ostyr-agent-enrol [--settings <file>] issue-code <tenant> [--ttl <minutes>].


use agent_enrol::cli::{finish_code, run};
use std::io::{stderr, stdout};
use std::process::ExitCode;


#[tokio::main(flavor = "current_thread")]
async fn main() -> std::io::Result<ExitCode> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let result = run(&arguments, &mut stdout()).await;
    finish_code(result, &mut stderr()).map(ExitCode::from)
}
