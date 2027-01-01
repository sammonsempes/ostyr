//! Usage: ostyr-agent-enrol [--settings <file>] issue-code <tenant> [--ttl <minutes>], or ostyr-agent-enrol serve <module.yaml> <service.yaml>.


use agent_enrol::start::run_main;
use core_config::main_helpers::checked_multi_thread_runtime;
use std::io::{stderr, stdout};
use std::process::ExitCode;


fn main() -> std::io::Result<ExitCode> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    run_main(&arguments, checked_multi_thread_runtime, &mut stdout(), &mut stderr())
}
