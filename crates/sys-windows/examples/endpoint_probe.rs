//! Usage: `endpoint_probe pids <image>`, `rows <remote-port> <cap-bytes> <pid>...`, `session <pid>` or `notice <session> <seconds> <title> <text>`. Windows only (live proof tool).
use std::error::Error;
use std::io::{stdout, Write};


#[cfg(windows)]
const FIRST_ARGUMENT: usize = 2;


#[cfg(windows)]
const THIRD_ARGUMENT: usize = 4;


#[cfg(windows)]
const SECOND_ARGUMENT: usize = 3;


#[cfg(windows)]
const TITLE_ARGUMENT: usize = 4;


#[cfg(windows)]
const TEXT_ARGUMENT: usize = 5;


#[cfg(windows)]
fn argument(arguments: &[String], index: usize) -> Result<&String, Box<dyn Error>> {
    arguments.get(index).ok_or_else(|| "missing argument".into())
}


#[cfg(windows)]
fn main() -> Result<(), Box<dyn Error>> {
    use std::path::Path;
    use sys_windows::deadline::spawn_thread;
    use sys_windows::endpoint_native::{endpoint_pids, session_of};
    use sys_windows::notice_native::send_notice;
    use sys_windows::notice_plan::{MAX_NOTICE_WORKERS, NOTICE_DEADLINE};
    use sys_windows::range_workers::range_workers;
    use sys_windows::relay_native::endpoint_relay_rows;
    use sys_windows::types::TableCap;
    let arguments = std::env::args().collect::<Vec<String>>();
    match arguments.get(1).map(String::as_str) {
        Some("pids") => {
            let started = std::time::Instant::now();
            let pids = endpoint_pids(Path::new(argument(&arguments, FIRST_ARGUMENT)?))?;
            writeln!(stdout(), "pids={pids:?} elapsed_ms={}", started.elapsed().as_millis())?;
            Ok(())
        }
        Some("rows") => {
            let port: u16 = argument(&arguments, FIRST_ARGUMENT)?.parse()?;
            let cap = TableCap {
                max_bytes: argument(&arguments, SECOND_ARGUMENT)?.parse()?,
            };
            let pids = arguments
                .iter()
                .skip(THIRD_ARGUMENT)
                .map(|text| text.parse::<u32>())
                .collect::<Result<Vec<_>, _>>()?;
            let started = std::time::Instant::now();
            let rows = endpoint_relay_rows(&pids, port, cap)?;
            writeln!(
                stdout(),
                "scanned={} kept={} elapsed_ms={}",
                rows.scanned,
                rows.rows.len(),
                started.elapsed().as_millis()
            )?;
            rows.rows
                .iter()
                .try_for_each(|row| writeln!(stdout(), "{} {} {} {}", row.pid, row.state, row.local, row.remote))?;
            Ok(())
        }
        Some("session") => {
            writeln!(stdout(), "{}", session_of(argument(&arguments, FIRST_ARGUMENT)?.parse()?)?)?;
            Ok(())
        }
        Some("notice") => {
            let workers = range_workers(MAX_NOTICE_WORKERS);
            send_notice(
                &workers,
                NOTICE_DEADLINE,
                spawn_thread,
                argument(&arguments, FIRST_ARGUMENT)?.parse()?,
                argument(&arguments, TITLE_ARGUMENT)?,
                argument(&arguments, TEXT_ARGUMENT)?,
                argument(&arguments, SECOND_ARGUMENT)?.parse()?,
            )?;
            writeln!(stdout(), "sent")?;
            Ok(())
        }
        _ => {
            Err("usage: endpoint_probe pids <image> | rows <port> <cap> <pid>... | session <pid> | notice <session> <seconds> <title> <text>".into())
        }
    }
}


#[cfg(not(windows))]
fn main() -> Result<(), Box<dyn Error>> {
    writeln!(stdout(), "endpoint_probe runs on Windows only")?;
    Ok(())
}
