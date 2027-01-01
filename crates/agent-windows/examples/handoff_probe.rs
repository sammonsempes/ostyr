use std::error::Error;


#[cfg(windows)]
fn main() -> Result<(), Box<dyn Error>> {
    use agent_command::desktop_claim::Grant;
    use agent_windows::desktop_handoff::{expire_handoff, write_handoff};
    use std::io::Write;
    use std::path::Path;
    let mut arguments = std::env::args().skip(1);
    let mut next = || {
        arguments
            .next()
            .ok_or("usage: handoff_probe write <dir> <session> <token> <password> | expire <dir> <session>")
    };
    let mode = next()?;
    let directory = next()?;
    let session = next()?;
    let mut stdout = std::io::stdout();
    if mode == "write" {
        let grant = Grant {
            device_token: next()?.into(),
            password: next()?.into(),
        };
        writeln!(stdout, "write: {:?}", write_handoff(Path::new(&directory), &session, &grant))?;
    } else {
        writeln!(stdout, "expire: {:?}", expire_handoff(Path::new(&directory), &session))?;
    }
    Ok(())
}


#[cfg(not(windows))]
fn main() -> Result<(), Box<dyn Error>> {
    Err("handoff_probe runs on Windows only".into())
}
