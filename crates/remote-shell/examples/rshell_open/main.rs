//! Usage: `rshell_open <pg.yaml> <out-dir>`; the live proof of `POST /remote-shell/sessions` over real PostgreSQL, a real command-issue issuer and a recording publisher.
#[cfg(unix)]
mod proof;


#[cfg(unix)]
fn main() -> std::io::Result<std::process::ExitCode> {
    proof::main_exit()
}


#[cfg(not(unix))]
fn main() {}
