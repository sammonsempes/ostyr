//! Usage: `rd_open <pg.yaml> <out-dir>`; the live proof of `POST /remote-desktop/sessions` over real PostgreSQL, a real CP3 issuer and a recording publisher.
#[cfg(unix)]
mod proof;


#[cfg(unix)]
fn main() -> std::io::Result<std::process::ExitCode> {
    proof::main_exit()
}


#[cfg(not(unix))]
fn main() {}
