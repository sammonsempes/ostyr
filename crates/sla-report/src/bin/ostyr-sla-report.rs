//! Usage: ostyr-sla-report <service.yaml>.


use sla_report::serve::{exit_code, run};
use std::io::{stderr, Write};
use std::process::ExitCode;


fn main() -> std::io::Result<ExitCode> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let result = run(&arguments);
    let code = exit_code(&result);
    result.err().map_or(Ok(code), |error| writeln!(stderr(), "{error}").map(|()| code))
}
