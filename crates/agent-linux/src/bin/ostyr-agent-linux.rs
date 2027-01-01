#[cfg(unix)]
fn main() -> std::process::ExitCode {
    agent_linux::serve::run_service(
        std::env::args().skip(1).collect(),
        core_config::main_helpers::checked_multi_thread_runtime,
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    )
}


#[cfg(not(unix))]
fn main() -> std::process::ExitCode {
    std::process::ExitCode::FAILURE
}
