//! Usage: ostyr-passkey-enrol <module.yaml> <enrol.yaml>, or ostyr-passkey-enrol issue|revoke <module.yaml> <enrol.yaml> <tenant> <user-id>.


use passkey_enrol::cli::{is_command, run_cli};
use passkey_enrol::serve::{finish_code, interrupt_wait, run_service};
use std::io::{stderr, stdout};
use std::process::ExitCode;


#[tokio::main]
async fn main() -> std::io::Result<ExitCode> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if is_command(&arguments) {
        run_cli(&arguments, (&mut stdout(), &mut stderr())).await.map(ExitCode::from)
    } else {
        let result = run_service(&arguments, interrupt_wait()).await;
        finish_code(result, &mut stderr()).map(ExitCode::from)
    }
}
