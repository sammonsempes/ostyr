//! Usage: `kill_probe list` prints pid, parent, creation milliseconds, name and image of every process, `identity <pid>` prints one, `kill <pid> <start-millis> [boot-id]` runs the judged kill. Windows only.
use std::error::Error;
use std::io::{stdout, Write};


#[cfg(windows)]
const PID_ARGUMENT: usize = 2;


#[cfg(windows)]
const START_ARGUMENT: usize = 3;


#[cfg(windows)]
const BOOT_ARGUMENT: usize = 4;


#[cfg(windows)]
fn argument(arguments: &[String], index: usize) -> Result<&String, Box<dyn Error>> {
    arguments.get(index).ok_or_else(|| "missing argument".into())
}


#[cfg(windows)]
fn main() -> Result<(), Box<dyn Error>> {
    use sys_windows::process_judge::{outcome_code, outcome_word, NIL_BOOT_ID};
    use sys_windows::process_native::{process_identity, process_list, terminate_judged};
    use sys_windows::types::ExpectedProcess;
    let arguments = std::env::args().collect::<Vec<String>>();
    match arguments.get(1).map(String::as_str) {
        Some("list") => {
            let list = process_list()?;
            for entry in &list.entries {
                writeln!(
                    stdout(),
                    "{}\t{}\t{:?}\t{}\t{:?}",
                    entry.pid,
                    entry.parent_pid,
                    entry.creation_millis,
                    entry.name,
                    entry.image
                )?;
            }
            writeln!(stdout(), "omitted={} unreadable={}", list.omitted, list.unreadable)?;
            Ok(())
        }
        Some("identity") => {
            let identity = process_identity(argument(&arguments, PID_ARGUMENT)?.parse()?).map_err(|outcome| outcome_word(&outcome))?;
            writeln!(stdout(), "{}\t{:?}", identity.creation_millis, identity.image)?;
            Ok(())
        }
        Some("kill") => {
            let boot_id = arguments.get(BOOT_ARGUMENT).map_or(NIL_BOOT_ID.to_string(), Clone::clone);
            let expected = ExpectedProcess {
                start_millis: argument(&arguments, START_ARGUMENT)?.parse()?,
                boot_id,
            };
            let outcome = terminate_judged(argument(&arguments, PID_ARGUMENT)?.parse()?, &expected);
            writeln!(stdout(), "{} {:?}", outcome_word(&outcome), outcome_code(&outcome))?;
            Ok(())
        }
        _ => Err("usage: kill_probe list | identity <pid> | kill <pid> <start-millis> [boot-id]".into()),
    }
}


#[cfg(not(windows))]
fn main() -> Result<(), Box<dyn Error>> {
    writeln!(stdout(), "kill_probe runs on Windows only")?;
    Ok(())
}
