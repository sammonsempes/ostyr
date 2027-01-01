//! Usage: `desktop_state`. Prints the state word of the remote desktop endpoint unit, read through systemctl as the agent does. Unix only.
#[cfg(unix)]
use agent_linux::desktop_unit::{endpoint_state, state_word};
#[cfg(unix)]
use agent_linux::sensor::run_update_command;
#[cfg(unix)]
use std::error::Error;
#[cfg(unix)]
use std::io::{stdout, Write};


#[cfg(unix)]
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    writeln!(stdout(), "remote_desktop={}", state_word(endpoint_state(run_update_command).await))?;
    Ok(())
}


#[cfg(not(unix))]
fn main() {}
