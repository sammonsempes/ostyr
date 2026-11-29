#[cfg(unix)]
fn main() -> std::process::ExitCode {
    site_collector::serve::main_exit(std::env::args().skip(1).collect())
}


#[cfg(not(unix))]
fn main() -> std::process::ExitCode {
    tracing::error!("ostyr-site-collector runs on Unix only");
    std::process::ExitCode::FAILURE
}
