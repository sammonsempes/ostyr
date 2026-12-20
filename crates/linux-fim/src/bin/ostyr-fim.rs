//! Usage: `ostyr-fim render <roles.yaml> <role> <out-dir>` writes one policy file per Tetragon TracingPolicy of the role; `ostyr-fim plant <roles.yaml> <role> <planted.tsv>` plants the decoys.
use std::io::{stderr, Write};
use std::process::ExitCode;


#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let result = linux_fim::install::run(&words, &linux_fim::plant::os_ops(), &mut std::io::stdout());
    result.map_or_else(|error| report(&error), |()| ExitCode::SUCCESS)
}


#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    report(&linux_fim::error::PlantError::Unsupported)
}


fn report(error: &dyn std::error::Error) -> ExitCode {
    writeln!(stderr(), "ostyr-fim: {error}").map_or(ExitCode::FAILURE, |()| ExitCode::FAILURE)
}
