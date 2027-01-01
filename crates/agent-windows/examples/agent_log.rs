//! Proof driver: `agent_log <state-dir> <lines> [cap-bytes]` installs `agent.log` as the service would and logs `lines` events.

use agent_channel::spool_dirs::platform_entries_judge;
use agent_windows::agent_log::{install_agent_log, MAX_LOG_BYTES};
use agent_windows::serve::{error_line, exit_code, judged_state_directory, ServeError, StartError};
use std::io::{stderr, Write};
use std::path::Path;
use std::process::ExitCode;


fn run(arguments: &[String]) -> Result<(), ServeError> {
    let (state, lines, cap) = match arguments {
        [state, lines] => Ok((state, lines, MAX_LOG_BYTES.to_string())),
        [state, lines, cap] => Ok((state, lines, cap.clone())),
        _ => Err(ServeError::Usage),
    }?;
    let count: u64 = lines.parse().map_err(|_| ServeError::Usage)?;
    let size: u64 = cap.parse().map_err(|_| ServeError::Usage)?;
    let judged = judged_state_directory(Path::new(state)).map_err(StartError::StateDir)?;
    install_agent_log(&judged, platform_entries_judge, size)?;
    (0..count).for_each(|round| tracing::info!(round, "agent log proof line"));
    Ok(())
}


fn main() -> std::io::Result<ExitCode> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let result = run(&arguments);
    let code = exit_code(&result);
    result
        .err()
        .map_or(Ok(code), |error| writeln!(stderr(), "{}", error_line(&error)).map(|()| code))
}
