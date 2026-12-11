//! Usage: ostyr-platform <module.yaml>; with the phishing child argument it runs one isolated triage instead.


#[cfg(unix)]
use platform::phishing::{child_requested, run_child};
#[cfg(windows)]
use platform::phishing_unsupported::{child_requested, run_child};
use platform::serve::run;
use std::io::{stderr, Write};
use std::process::ExitCode;


fn serve(arguments: &[String]) -> std::io::Result<ExitCode> {
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    runtime.block_on(async {
        match run(arguments).await {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(error) => writeln!(stderr(), "{error}").map(|()| ExitCode::FAILURE),
        }
    })
}


fn main() -> std::io::Result<ExitCode> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if child_requested(&arguments) {
        Ok(run_child())
    } else {
        serve(&arguments)
    }
}
