//! Usage: ostyr-passkey-enrol <module.yaml> <enrol.yaml>, or ostyr-passkey-enrol issue|revoke <module.yaml> <enrol.yaml> <tenant> <user-id>.


use passkey_enrol::entry::run_production;
use std::io::{stderr, stdout};
use std::process::ExitCode;


fn main() -> std::io::Result<ExitCode> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    run_production(&arguments, (&mut stdout(), &mut stderr())).map(ExitCode::from)
}
