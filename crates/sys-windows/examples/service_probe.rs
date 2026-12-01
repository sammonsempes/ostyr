//! Usage: `service_probe install <name> <program-dir> <data-dir>` registers this executable as a service (the SCM starts it as `service_probe <state> <spool>`), `dir <path>` creates or judges one protected directory, `register <name> <exe> <argument>...` registers an existing executable. Windows only.
use std::error::Error;
use std::io::{stdout, Write};


#[cfg(windows)]
const STOP_HOLD_FILE: &str = "stop-hold";


#[cfg(windows)]
const STOP_BUDGET_FILE: &str = "stop-budget";


#[cfg(windows)]
const DEFAULT_STOP_BUDGET_SECONDS: u64 = 60;


#[cfg(windows)]
const EXIT_CODE_FILE: &str = "exit-code";


#[cfg(windows)]
const START_DELAY_FILE: &str = "start-delay";


#[cfg(windows)]
const NAME_ARGUMENT: usize = 2;


#[cfg(windows)]
const SERVICE_ARGUMENT_COUNT: usize = 3;


#[cfg(windows)]
fn body(control: sys_windows::types::ServiceControl) -> u32 {
    use sys_windows::service_native::{report_running, report_stopping};
    let delay = std::env::args()
        .nth(1)
        .and_then(|state| std::fs::read_to_string(std::path::Path::new(&state).join(START_DELAY_FILE)).ok())
        .and_then(|text| text.trim().parse::<u64>().ok())
        .unwrap_or(0);
    std::thread::sleep(std::time::Duration::from_secs(delay));
    let started = report_running(&control);
    let stopped = control.stops.recv();
    let stopping = report_stopping(&control);
    let hold = std::env::args()
        .nth(1)
        .and_then(|state| std::fs::read_to_string(std::path::Path::new(&state).join(STOP_HOLD_FILE)).ok())
        .and_then(|text| text.trim().parse::<u64>().ok())
        .unwrap_or(0);
    std::thread::sleep(std::time::Duration::from_secs(hold));
    let configured = std::env::args()
        .nth(1)
        .and_then(|state| std::fs::read_to_string(std::path::Path::new(&state).join(EXIT_CODE_FILE)).ok())
        .and_then(|text| text.trim().parse::<u32>().ok())
        .unwrap_or(0);
    if started.is_err() || stopping.is_err() || stopped.is_err() {
        1
    } else {
        configured
    }
}


#[cfg(windows)]
fn install(name: &str, program_dir: &str, data_dir: &str) -> Result<(), Box<dyn Error>> {
    use std::path::Path;
    use sys_windows::service_native::{create_protected_directory, install_executable, register_service};
    use sys_windows::types::{Installed, ServiceSpec};
    let data = create_protected_directory(Path::new(data_dir))?;
    let state = create_protected_directory(&data.path.join("state"))?;
    let spool = create_protected_directory(&data.path.join("spool"))?;
    let program = create_protected_directory(Path::new(program_dir))?;
    let (Installed::Created(installed) | Installed::Reused(installed)) = install_executable(&std::env::current_exe()?, &program)?;
    register_service(&ServiceSpec {
        name: name.to_string(),
        executable: installed.display().to_string(),
        arguments: vec![state.path.display().to_string(), spool.path.display().to_string()],
    })?;
    writeln!(stdout(), "installed {name} at {}", installed.display())?;
    Ok(())
}


#[cfg(windows)]
fn main() -> Result<(), Box<dyn Error>> {
    let arguments = std::env::args().collect::<Vec<String>>();
    match arguments.get(1).map(String::as_str) {
        Some("dir") => {
            let path = arguments.get(NAME_ARGUMENT).ok_or("usage: service_probe dir <path>")?;
            let made = sys_windows::service_native::create_protected_directory(std::path::Path::new(path))?;
            writeln!(stdout(), "directory accepted {}", made.path.display())?;
            Ok(())
        }
        Some("register") => {
            let name = arguments
                .get(NAME_ARGUMENT)
                .ok_or("usage: service_probe register <name> <exe> <argument>...")?;
            let executable = arguments.get(SERVICE_ARGUMENT_COUNT).ok_or("missing executable")?;
            sys_windows::service_native::register_service(&sys_windows::types::ServiceSpec {
                name: name.clone(),
                executable: executable.clone(),
                arguments: arguments.iter().skip(SERVICE_ARGUMENT_COUNT + 1).cloned().collect(),
            })?;
            writeln!(stdout(), "registered {name}")?;
            Ok(())
        }
        Some("install") => {
            let name = arguments
                .get(NAME_ARGUMENT)
                .ok_or("usage: service_probe install <name> <program-dir> <data-dir>")?;
            let program = arguments.get(SERVICE_ARGUMENT_COUNT).ok_or("missing program directory")?;
            let data = arguments.get(SERVICE_ARGUMENT_COUNT + 1).ok_or("missing data directory")?;
            install(name, program, data)
        }
        _ => {
            let budget = std::env::args()
                .nth(1)
                .and_then(|state| std::fs::read_to_string(std::path::Path::new(&state).join(STOP_BUDGET_FILE)).ok())
                .and_then(|text| text.trim().parse::<u64>().ok())
                .unwrap_or(DEFAULT_STOP_BUDGET_SECONDS);
            sys_windows::service_native::run_service("OstyrAgentProbe", body, std::time::Duration::from_secs(budget))?;
            Ok(())
        }
    }
}


#[cfg(not(windows))]
fn main() -> Result<(), Box<dyn Error>> {
    writeln!(stdout(), "service_probe runs on Windows only")?;
    Ok(())
}
