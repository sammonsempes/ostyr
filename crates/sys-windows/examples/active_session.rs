//! Usage: `active_session` prints the one local user at the screen (session id, SID, filtered account) or the named refusal. Windows only; run as SYSTEM.
use std::error::Error;
use std::io::{stdout, Write};


#[cfg(windows)]
fn main() -> Result<(), Box<dyn Error>> {
    use sys_windows::active_session::active_user_session;
    match active_user_session() {
        Ok(session) => writeln!(
            stdout(),
            "SELECT session={} sid={} account={}",
            session.session_id,
            session.sid,
            session.account
        )?,
        Err(error) => writeln!(stdout(), "SELECT none: {error} ({error:?})")?,
    }
    Ok(())
}


#[cfg(not(windows))]
fn main() -> Result<(), Box<dyn Error>> {
    writeln!(stdout(), "active_session runs on Windows only")?;
    Ok(())
}
