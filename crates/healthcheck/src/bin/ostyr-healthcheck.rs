use healthcheck::app::{report, run};
use healthcheck::probe::{connect_real, now_real, stat_real};
use std::process::ExitCode;


fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let outcome = run(&args, connect_real, stat_real, now_real);
    ExitCode::from(report(&outcome, &mut std::io::stdout()))
}
