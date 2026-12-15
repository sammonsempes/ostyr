//! Live proof tool (Windows): `consent_probe launch <session|active> <requester> <minutes> <wait-ms>`; the helper mode is `consent-prompt <command> <minutes>`.
use std::error::Error;
use std::io::{stdout, Write};


#[cfg(windows)]
const UTF16_BYTES: usize = 2;


#[cfg(windows)]
const SLEEP_SECONDS: u64 = 300;


#[cfg(windows)]
const HANDLE_OPEN: u8 = 20;


#[cfg(windows)]
const HANDLE_CLOSED: u8 = 21;


#[cfg(windows)]
const STD_BASE: u8 = 30;


#[cfg(windows)]
const DESKTOP_VISIBLE: u8 = 40;


#[cfg(windows)]
const DESKTOP_OTHER: u8 = 41;


#[cfg(windows)]
const SPAWN_REFUSED: u8 = 50;


#[cfg(windows)]
const SPAWN_ALLOWED: u8 = 51;


#[cfg(windows)]
const EXIT_GRANT: u8 = 10;


#[cfg(windows)]
const EXIT_REFUSE: u8 = 11;


#[cfg(windows)]
const EXIT_OTHER: u8 = 12;


#[cfg(windows)]
const EXIT_FAILED: u8 = 14;


#[cfg(windows)]
const NAME_UNITS: usize = 256;


#[cfg(windows)]
fn handle_probe(value: &str) -> u8 {
    use windows::Win32::Foundation::{GetHandleInformation, HANDLE};
    let number: usize = value.parse().unwrap_or(0);
    let mut flags = 0;
    // SAFETY: only the flags of a numeric handle value of this process are read; nothing is kept or closed.
    let found = unsafe { GetHandleInformation(HANDLE(std::ptr::with_exposed_provenance_mut(number)), &mut flags) };
    if found.is_ok() {
        HANDLE_OPEN
    } else {
        HANDLE_CLOSED
    }
}


#[cfg(windows)]
fn standard_probe() -> u8 {
    use std::os::windows::io::AsRawHandle;
    let handles = [
        std::io::stdin().as_raw_handle(),
        std::io::stdout().as_raw_handle(),
        std::io::stderr().as_raw_handle(),
    ];
    let open = handles.iter().filter(|handle| !handle.is_null() && handle.addr() != usize::MAX).count();
    STD_BASE + u8::try_from(open).unwrap_or(u8::MAX - STD_BASE)
}


#[cfg(windows)]
fn object_name(object: windows::Win32::Foundation::HANDLE) -> String {
    use windows::Win32::System::StationsAndDesktops::{GetUserObjectInformationW, UOI_NAME};
    let mut buffer = [0u16; NAME_UNITS];
    let mut needed = 0;
    // SAFETY: the buffer is writable for the byte size passed and `needed` is a valid out pointer.
    let read = unsafe {
        GetUserObjectInformationW(
            object,
            UOI_NAME,
            Some(buffer.as_mut_ptr().cast()),
            u32::try_from(std::mem::size_of_val(&buffer)).unwrap_or(0),
            Some(&mut needed),
        )
    };
    let units = usize::try_from(needed).unwrap_or(0) / UTF16_BYTES;
    read.map_or_else(
        |error| format!("error {error}"),
        |()| buffer.get(..units.saturating_sub(1)).map_or_else(String::new, String::from_utf16_lossy),
    )
}


#[cfg(windows)]
fn desktop_probe() -> Result<u8, Box<dyn Error>> {
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::StationsAndDesktops::{GetProcessWindowStation, GetThreadDesktop};
    use windows::Win32::System::Threading::GetCurrentThreadId;
    // SAFETY: the call returns this process's window station handle, which must not be closed.
    let station = unsafe { GetProcessWindowStation() }.map_err(|error| error.to_string())?;
    // SAFETY: the call reads the id of the calling thread.
    let thread = unsafe { GetCurrentThreadId() };
    // SAFETY: the call returns this thread's desktop handle, which must not be closed.
    let desktop = unsafe { GetThreadDesktop(thread) }.map_err(|error| error.to_string())?;
    let names = (object_name(HANDLE(station.0)), object_name(HANDLE(desktop.0)));
    writeln!(std::io::stderr(), "station={} desktop={}", names.0, names.1)?;
    Ok(if names.0 == "WinSta0" && names.1 == "Default" {
        DESKTOP_VISIBLE
    } else {
        DESKTOP_OTHER
    })
}


#[cfg(windows)]
fn spawn_probe() -> u8 {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    let started = std::process::Command::new(format!("{root}\\System32\\cmd.exe"))
        .args(["/c", "exit"])
        .status();
    if started.is_ok() {
        SPAWN_ALLOWED
    } else {
        SPAWN_REFUSED
    }
}


#[cfg(windows)]
fn dialog_probe(argument: &str) -> Result<u8, Box<dyn Error>> {
    use sys_windows::code_dialog_native::ask_code;
    use sys_windows::consent_plan::CONSENT_WAIT_SECONDS;
    use sys_windows::types::Answer;
    let (code, seconds) = match argument.split_once('-') {
        Some((code, seconds)) => (code, seconds.parse()?),
        None => (argument, CONSENT_WAIT_SECONDS),
    };
    let asked = ask_code("Ostyr consent probe", "Type the code to accept.", code, seconds);
    Ok(match asked {
        Ok(Answer::Match) => EXIT_GRANT,
        Ok(Answer::Mismatch | Answer::Cancel) => EXIT_REFUSE,
        Ok(Answer::Timeout | Answer::Other) => EXIT_OTHER,
        Err(_) => EXIT_FAILED,
    })
}


#[cfg(windows)]
fn helper(command: &str) -> Result<u8, Box<dyn Error>> {
    Ok(match command.split_once('-') {
        Some(("exit", number)) => number.parse()?,
        Some(("inherit", value)) => handle_probe(value),
        Some(("dialog", argument)) => dialog_probe(argument)?,
        _ => match command {
            "sleep" => {
                std::thread::sleep(std::time::Duration::from_secs(SLEEP_SECONDS));
                0
            }
            "std" => standard_probe(),
            "desktop" => desktop_probe()?,
            "spawn" => spawn_probe(),
            _ => EXIT_OTHER,
        },
    })
}


#[cfg(windows)]
fn launcher_in_job() -> Result<bool, Box<dyn Error>> {
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::JobObjects::IsProcessInJob;
    use windows::Win32::System::Threading::GetCurrentProcess;
    let mut result = false.into();
    // SAFETY: the call returns the pseudo-handle of the current process, which needs no closing.
    let current = unsafe { GetCurrentProcess() };
    // SAFETY: the pseudo-handle is valid, no job handle is given and `result` is a valid out pointer.
    unsafe { IsProcessInJob(current, None::<HANDLE>, &mut result) }.map_err(|error| error.to_string())?;
    Ok(result.as_bool())
}


#[cfg(windows)]
fn launch(session: &str, requester: &str, minutes: &str, wait: &str) -> Result<(), Box<dyn Error>> {
    use sys_windows::active_session::active_user_session;
    use sys_windows::consent_launch::launch_consent_helper;
    let session_id = if session == "active" {
        active_user_session()?.session_id
    } else {
        session.parse()?
    };
    let program = std::env::current_exe()?.to_string_lossy().into_owned();
    writeln!(stdout(), "launcher in a job: {}", launcher_in_job()?)?;
    writeln!(
        stdout(),
        "session={session_id} outcome={:?}",
        launch_consent_helper(session_id, &program, requester, minutes.parse()?, wait.parse()?)
    )?;
    Ok(())
}


#[cfg(windows)]
fn main() -> Result<std::process::ExitCode, Box<dyn Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match arguments.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["consent-prompt", command, _minutes] => Ok(std::process::ExitCode::from(helper(command)?)),
        ["launch", session, requester, minutes, wait] => launch(session, requester, minutes, wait).map(|()| std::process::ExitCode::SUCCESS),
        _ => {
            writeln!(stdout(), "usage: consent_probe launch <session|active> <requester> <minutes> <wait-ms>")?;
            Ok(std::process::ExitCode::SUCCESS)
        }
    }
}


#[cfg(not(windows))]
fn main() -> Result<(), Box<dyn Error>> {
    writeln!(stdout(), "consent_probe runs on Windows only")?;
    Ok(())
}
