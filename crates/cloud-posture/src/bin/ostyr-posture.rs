//! Usage: ostyr-posture <settings.yaml>.

#[cfg(unix)]
mod unix {
    use cloud_posture::serve::{exit_with, launch_service};
    use core_config::main_helpers::{checked_multi_thread_runtime, runtime_workers};
    use std::io::stderr;
    use std::process::ExitCode;

    pub fn execute() -> std::io::Result<ExitCode> {
        let arguments: Vec<String> = std::env::args().skip(1).collect();
        checked_multi_thread_runtime(runtime_workers()).and_then(|runtime| exit_with(&runtime.block_on(launch_service(&arguments)), &mut stderr()))
    }
}


#[cfg(unix)]
fn main() -> std::io::Result<std::process::ExitCode> {
    unix::execute()
}


#[cfg(not(unix))]
fn main() {}
