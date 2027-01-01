//! Usage: `shell_token [inspect]`. Logs the shell account on and prints the judged token, or both tokens unjudged (Windows only).
#[cfg(windows)]
use std::io::Write;
#[cfg(windows)]
use sys_windows::shell_token::{inspect_shell_token, open_shell_token, shell_token_facts};
#[cfg(windows)]
use sys_windows::shell_token_judge::privilege_name;
#[cfg(windows)]
use sys_windows::shell_token_types::TokenFacts;


#[cfg(windows)]
fn show(out: &mut impl Write, label: &str, facts: &TokenFacts) -> std::io::Result<()> {
    writeln!(out, "{label}: user={} owner={}", facts.user, facts.owner)?;
    writeln!(
        out,
        "{label}: elevation_type={} elevated={} session={} appcontainer={} ui_access={} restricted={} capabilities={} device_groups={} level={:?}",
        facts.elevation_type,
        facts.elevated,
        facts.session_id,
        facts.app_container,
        facts.ui_access,
        facts.restricted_sids,
        facts.capabilities,
        facts.device_groups,
        facts.impersonation_level
    )?;
    facts
        .groups
        .iter()
        .try_for_each(|group| writeln!(out, "{label}: group {} attributes={:#010x}", group.sid, group.attributes))?;
    facts
        .privileges
        .iter()
        .try_for_each(|luid| writeln!(out, "{label}: privilege {} ({luid})", privilege_name(*luid)))
}


#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut out = std::io::stdout();
    let mode = std::env::args().nth(1).unwrap_or_else(|| "judge".to_string());
    if mode == "inspect" {
        let inspection = inspect_shell_token()?;
        writeln!(out, "account: {:?}", inspection.account)?;
        show(&mut out, "raw", &inspection.raw)?;
        show(&mut out, "final", &inspection.restricted)?;
    } else {
        match open_shell_token() {
            Ok(token) => {
                writeln!(out, "accepted: user={}", token.user)?;
                show(&mut out, "final", &shell_token_facts(&token)?)?;
            }
            Err(error) => writeln!(out, "refused: {error}")?,
        }
    }
    Ok(())
}


#[cfg(not(windows))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;
    writeln!(std::io::stdout(), "shell_token runs on Windows only")?;
    Ok(())
}
