//! Usage: ostyr-forward-auth <module.yaml> <service.yaml>.


#[cfg(unix)]
fn main() -> std::io::Result<std::process::ExitCode> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    forward_auth::start::run_main(
        &arguments,
        core_config::main_helpers::checked_multi_thread_runtime,
        &mut std::io::stderr(),
    )
}


#[cfg(not(unix))]
fn main() {}
