//! Usage: `desktop_consent session | ask <uid> <session id> <requester> | notify <uid> <text> [replace id]`. Runs the production session lookup, consent prompt or notification and prints the result. Linux only.
#[cfg(target_os = "linux")]
use agent_linux::desktop_consent::{ask_consent, notify_user, run_prompt_command, system_random};
#[cfg(target_os = "linux")]
use agent_linux::desktop_session::active_session_uid;
#[cfg(target_os = "linux")]
use agent_linux::sensor::run_update_command;
#[cfg(target_os = "linux")]
use std::error::Error;
#[cfg(target_os = "linux")]
use std::io::{stdout, Write};


#[cfg(target_os = "linux")]
const USAGE: &str = "usage: desktop_consent session | ask <uid> <session id> <requester> | notify <uid> <text> [replace id]";


#[cfg(target_os = "linux")]
const UID_POSITION: usize = 2;


#[cfg(target_os = "linux")]
const THIRD_POSITION: usize = 3;


#[cfg(target_os = "linux")]
const FOURTH_POSITION: usize = 4;


#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    tracing_subscriber::fmt().with_writer(std::io::stderr).try_init()?;
    let arguments: Vec<String> = std::env::args().collect();
    let word = |position: usize| arguments.get(position).map(String::as_str).ok_or(USAGE);
    match word(1)? {
        "session" => writeln!(stdout(), "{:?}", active_session_uid(run_update_command).await)?,
        "ask" => {
            let answer = ask_consent(
                run_prompt_command,
                system_random,
                word(UID_POSITION)?.parse()?,
                word(THIRD_POSITION)?,
                word(FOURTH_POSITION)?,
            )
            .await;
            writeln!(stdout(), "{answer:?}")?;
        }
        "notify" => {
            let replace = arguments.get(FOURTH_POSITION).map(|text| text.parse()).transpose()?;
            let shown = notify_user(run_update_command, word(UID_POSITION)?.parse()?, word(THIRD_POSITION)?, replace).await;
            writeln!(stdout(), "{shown:?}")?;
        }
        _ => Err(USAGE)?,
    }
    Ok(())
}


#[cfg(not(target_os = "linux"))]
fn main() {}
