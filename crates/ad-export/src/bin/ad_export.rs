//! The exporter binary: with the child argument it is the isolated child, otherwise it runs one harness hook (`ad_export <hook> [parameter] [deadline_millis]`).

#[cfg(target_os = "linux")]
mod linux {
    use ad_export::cli::entry;
    use std::io::{stdin, stdout};
    use std::process::ExitCode;
    use tracing::error;

    pub fn run() -> ExitCode {
        let arguments: Vec<String> = std::env::args().skip(1).collect();
        match entry(&arguments, std::env::current_exe(), (&mut stdin().lock(), &mut stdout())) {
            Ok(code) => ExitCode::from(code),
            Err(failure) => {
                let reason = failure.to_string();
                error!(reason, "the exporter stopped");
                ExitCode::FAILURE
            }
        }
    }
}


#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux::run()
}


#[cfg(not(target_os = "linux"))]
fn main() {}
