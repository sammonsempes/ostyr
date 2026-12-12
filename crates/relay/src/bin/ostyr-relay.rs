#[cfg(unix)]
fn main() -> std::process::ExitCode {
    relay::app::run_process(
        std::env::args().skip(1).collect(),
        core_config::main_helpers::runtime_workers(),
        core_config::main_helpers::checked_multi_thread_runtime,
    )
}


#[cfg(not(unix))]
fn main() -> std::process::ExitCode {
    std::process::ExitCode::FAILURE
}
