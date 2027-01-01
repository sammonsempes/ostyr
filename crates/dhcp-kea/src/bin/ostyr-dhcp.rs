//! Usage: ostyr-dhcp <settings.yaml>.


#[cfg(unix)]
#[tokio::main(flavor = "current_thread")]
async fn main() -> std::io::Result<std::process::ExitCode> {
    use dhcp_kea::serve::{exit_code, run, termination};
    use dhcp_kea::signals::early_reloads;
    use std::io::Write;
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let early = early_reloads()?;
    let interrupt = termination()?;
    let result = run(&arguments, interrupt, early).await;
    let code = exit_code(&result);
    result
        .err()
        .map_or(Ok(code), |error| writeln!(std::io::stderr(), "{error}").map(|()| code))
}


#[cfg(not(unix))]
fn main() -> std::process::ExitCode {
    std::process::ExitCode::FAILURE
}
