#[cfg(target_os = "linux")]
use core_config::secret_check::run_reporting;
#[cfg(target_os = "linux")]
use core_config::sops_run::production_run;
#[cfg(target_os = "linux")]
use std::io::{stderr, stdout};
use std::process::ExitCode;


#[cfg(target_os = "linux")]
fn main() -> std::io::Result<ExitCode> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    run_reporting(&borrowed, &mut stdout(), &mut stderr(), &production_run())
}


#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    ExitCode::SUCCESS
}
