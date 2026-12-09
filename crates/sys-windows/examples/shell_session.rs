//! Usage: `shell_session <temp-directory> <commands-file>`. Runs the lines of the file in a shell started with the judged `ostyr-shell` token and prints the output (Windows only, as SYSTEM).
#[cfg(windows)]
use std::io::Write;
#[cfg(windows)]
use sys_windows::session::{close_console, job_limits, process_id, read_output, shell_in_job, spawn_shell_session, write_input};
#[cfg(windows)]
use sys_windows::shell_token::open_shell_token;


#[cfg(windows)]
const MARKER: &str = "OSTYRDONE";


#[cfg(windows)]
const MARKER_COMMAND: &str = "echo OSTYR^DONE";


#[cfg(windows)]
const LABEL: &str = "t894c";


#[cfg(windows)]
const COLUMNS: u32 = 200;


#[cfg(windows)]
const ROWS: u32 = 50;


#[cfg(windows)]
const MAX_READS: usize = 10_000;


#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut out = std::io::stdout();
    let mut arguments = std::env::args().skip(1);
    let temp = arguments.next().ok_or("usage: shell_session <temp-directory> <command>...")?;
    let commands_file = arguments.next().ok_or("usage: shell_session <temp-directory> <commands-file>")?;
    let commands: Vec<String> = std::fs::read_to_string(commands_file)?.lines().map(str::to_string).collect();
    let token = open_shell_token()?;
    writeln!(out, "token user={}", token.user)?;
    let session = spawn_shell_session(COLUMNS, ROWS, LABEL, token, &temp)?;
    writeln!(
        out,
        "shell pid={} in_job={:?} limits={:?}",
        process_id(&session),
        shell_in_job(&session),
        job_limits(&session)
    )?;
    let script = format!("{}\r\n{MARKER_COMMAND}\r\n", commands.join("\r\n"));
    write_input(&session, script.as_bytes())?;
    let mut seen = String::new();
    let mut finished = false;
    let mut reads = 0;
    while !finished && reads < MAX_READS {
        let chunk = read_output(&session)?;
        let text = String::from_utf8_lossy(&chunk);
        write!(out, "{text}")?;
        out.flush()?;
        seen.push_str(&text);
        finished = chunk.is_empty() || seen.contains(MARKER);
        reads += 1;
    }
    writeln!(out, "\nfinished={finished} reads={reads}")?;
    close_console(&session)?;
    Ok(())
}


#[cfg(not(windows))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;
    writeln!(std::io::stdout(), "shell_session runs on Windows only")?;
    Ok(())
}
