//! Live proof tool (Windows): `consent_ask <program> <requester> <max-seconds>` runs the production consent prompt and prints the answer word.
use std::error::Error;
use std::io::{stdout, Write};


#[cfg(windows)]
fn main() -> Result<(), Box<dyn Error>> {
    use agent_windows::desktop_consent::{ask_consent, production_request};
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;
    agent_windows::serve::install_logging()?;
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match arguments.as_slice() {
        [program, requester, seconds] => {
            let mut request = production_request(requester, seconds.parse()?, Arc::new(AtomicBool::new(false)));
            request.program.clone_from(program);
            writeln!(stdout(), "answer={:?}", ask_consent(&request))?;
        }
        _ => writeln!(stdout(), "usage: consent_ask <program> <requester> <max-seconds>")?,
    }
    Ok(())
}


#[cfg(not(windows))]
fn main() -> Result<(), Box<dyn Error>> {
    writeln!(stdout(), "consent_ask runs on Windows only")?;
    Ok(())
}
