//! Usage: `sysmon_state service <name> | key <path below HKLM> | volumes | filters | instances <filter> | machine`. Prints one read of the Sysmon state (live proof tool, Windows only).
use std::error::Error;
use std::io::{stdout, Write};


#[cfg(windows)]
fn main() -> Result<(), Box<dyn Error>> {
    use std::time::Duration;
    use sys_windows::sysmon_native::{
        list_filter_instances, list_fixed_volumes, list_loaded_filters, native_machine, read_registry_key, read_service,
    };
    const DEADLINE_SECONDS: u64 = 60;
    const ARGUMENT_TARGET: usize = 2;
    let deadline = Duration::from_secs(DEADLINE_SECONDS);
    let command = std::env::args()
        .nth(1)
        .ok_or("usage: sysmon_state service|key|volumes|filters|instances|machine [name]")?;
    let target = std::env::args().nth(ARGUMENT_TARGET).unwrap_or_else(|| "none".to_owned());
    let mut out = stdout();
    match command.as_str() {
        "service" => writeln!(out, "{:#?}", read_service(&target, deadline))?,
        "key" => writeln!(out, "{:#?}", read_registry_key(&target, deadline))?,
        "volumes" => writeln!(out, "{:#?}", list_fixed_volumes(deadline))?,
        "filters" => writeln!(out, "{:#?}", list_loaded_filters(deadline))?,
        "instances" => writeln!(out, "{:#?}", list_filter_instances(&target, deadline))?,
        "machine" => writeln!(out, "{:#?}", native_machine())?,
        other => writeln!(out, "unknown command {other}")?,
    }
    Ok(())
}


#[cfg(not(windows))]
fn main() -> Result<(), Box<dyn Error>> {
    writeln!(stdout(), "sysmon_state runs on Windows only")?;
    Ok(())
}
