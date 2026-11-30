use crate::types::{KillOutcome, ProcessEntry, ProcessList};


/// The exit code `TerminateProcess` gives the victim (neither 0 nor 259, the still-active code).
pub const KILL_EXIT_CODE: u32 = 1;


/// The longest wait for the victim to end after `TerminateProcess`.
pub const KILL_WAIT_MILLIS: u32 = 3_000;


/// The most snapshot rows kept; the rest are counted.
pub const MAX_PROCESSES: usize = 4_096;


/// The longest image path read, in UTF-16 units.
pub const MAX_IMAGE_UNITS: usize = 32_768;


pub const FILETIME_UNIX_EPOCH: u64 = 116_444_736_000_000_000;


pub const FILETIME_TICKS_PER_MILLI: u64 = 10_000;


pub const WAIT_SIGNALLED: u32 = 0;


pub const WAIT_TIMED_OUT: u32 = 0x102;


const FILETIME_HIGH_SHIFT: u32 = 32;


const PID_GRANULARITY: u32 = 4;


const SYSTEM_PID: u32 = 4;


const ERROR_ACCESS_DENIED: u32 = 5;


const ERROR_INVALID_PARAMETER: u32 = 87;


const WIN32_HRESULT_HIGH: u32 = 0x8007;


const HRESULT_HIGH_SHIFT: u32 = 16;


const HRESULT_LOW_MASK: u32 = 0xFFFF;


pub const NIL_BOOT_ID: &str = "00000000-0000-0000-0000-000000000000";


pub const CRITICAL_IMAGES: [&str; 8] = [
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "svchost.exe",
];


/// The pid grammar: the kernel ignores the low two bits, so any other pid names a different process; 0 and 4 are the idle and system processes.
pub fn pid_verdict(pid: u32) -> Result<(), KillOutcome> {
    if !pid.is_multiple_of(PID_GRANULARITY) {
        Err(KillOutcome::InvalidPid)
    } else if pid == 0 || pid == SYSTEM_PID {
        Err(KillOutcome::ProtectedPid)
    } else {
        Ok(())
    }
}


/// A Linux boot id is not a Windows identity: only the nil UUID passes.
pub fn boot_verdict(boot_id: &str) -> Result<(), KillOutcome> {
    if boot_id == NIL_BOOT_ID {
        Ok(())
    } else {
        Err(KillOutcome::WrongPlatformIdentity)
    }
}


/// The Win32 code of an error: the low half of a `HRESULT_FROM_WIN32` value, any other value whole.
pub fn win32_code(hresult: i32) -> u32 {
    let code = hresult.cast_unsigned();
    if code >> HRESULT_HIGH_SHIFT == WIN32_HRESULT_HIGH {
        code & HRESULT_LOW_MASK
    } else {
        code
    }
}


/// What a failed `OpenProcess` means.
pub fn open_failure(code: u32) -> KillOutcome {
    if code == ERROR_INVALID_PARAMETER {
        KillOutcome::NoSuchProcess
    } else if code == ERROR_ACCESS_DENIED {
        KillOutcome::AccessDenied
    } else {
        KillOutcome::OpenFailed(code)
    }
}


/// A zero-timeout wait before the kill: `Ok` means the process still runs.
pub fn liveness_verdict(waited: u32, last_error: u32) -> Result<(), KillOutcome> {
    if waited == WAIT_TIMED_OUT {
        Ok(())
    } else if waited == WAIT_SIGNALLED {
        Err(KillOutcome::GoneBefore)
    } else {
        Err(KillOutcome::WaitFailed(last_error))
    }
}


pub fn filetime_ticks(high: u32, low: u32) -> u64 {
    u64::from(high) << FILETIME_HIGH_SHIFT | u64::from(low)
}


/// Milliseconds since 1970 of a FILETIME (100 ns ticks since 1601), truncated; a time before the Unix epoch is `None`.
pub fn filetime_to_unix_millis(ticks: u64) -> Option<u64> {
    ticks
        .checked_sub(FILETIME_UNIX_EPOCH)
        .map(|since_epoch| since_epoch / FILETIME_TICKS_PER_MILLI)
}


/// The creation time of the handle in Unix milliseconds: a failed query or a time before 1970 is `QueryFailed`.
pub fn creation_millis(created: Result<u64, u32>) -> Result<u64, KillOutcome> {
    let ticks = created.map_err(KillOutcome::QueryFailed)?;
    filetime_to_unix_millis(ticks).ok_or(KillOutcome::QueryFailed(0))
}


/// A creation time that differs from the command's means the pid was reused.
pub fn creation_verdict(actual_millis: u64, expected_millis: u64) -> Result<(), KillOutcome> {
    if actual_millis == expected_millis {
        Ok(())
    } else {
        Err(KillOutcome::ProcessChanged)
    }
}


/// Only an explicit false from `IsProcessCritical` continues.
pub fn critical_verdict(critical: Result<bool, u32>) -> Result<(), KillOutcome> {
    match critical {
        Ok(false) => Ok(()),
        Ok(true) => Err(KillOutcome::CriticalProcess),
        Err(code) => Err(KillOutcome::CriticalUnknown(code)),
    }
}


/// An unreadable or empty image path is refused; so is every System32 image of `CRITICAL_IMAGES` (case-insensitive over the whole path).
pub fn image_verdict(image: Option<&str>, system_directory: &str) -> Result<(), KillOutcome> {
    let path = image.filter(|text| !text.is_empty()).ok_or(KillOutcome::ImageUnknown)?;
    let lowered = path.to_ascii_lowercase();
    let directory = system_directory.to_ascii_lowercase();
    let critical = CRITICAL_IMAGES.iter().any(|name| lowered == format!("{directory}\\{name}"));
    if critical {
        Err(KillOutcome::CriticalImage)
    } else {
        Ok(())
    }
}


pub fn agent_verdict(pid: u32, agent_pid: u32) -> Result<(), KillOutcome> {
    if pid == agent_pid {
        Err(KillOutcome::AgentProcess)
    } else {
        Ok(())
    }
}


/// After a failed `TerminateProcess`: a signalled zero wait means the process ended by itself, anything else is the failure.
pub fn failed_terminate_outcome(code: u32, waited: u32) -> KillOutcome {
    if waited == WAIT_SIGNALLED {
        KillOutcome::ExitedBeforeKill
    } else {
        KillOutcome::TerminateFailed(code)
    }
}


/// After a successful `TerminateProcess` and the bounded wait: `Killed` only on a signalled wait.
pub fn terminated_outcome(waited: u32, last_error: u32) -> KillOutcome {
    if waited == WAIT_SIGNALLED {
        KillOutcome::Killed
    } else if waited == WAIT_TIMED_OUT {
        KillOutcome::SignalledNotExited
    } else {
        KillOutcome::WaitFailed(last_error)
    }
}


/// UTF-16 for display: an unpaired surrogate or a control character shows as U+FFFD, never an error and never raw.
pub fn shown_units(units: &[u16]) -> String {
    char::decode_utf16(units.iter().copied())
        .map(|decoded| {
            decoded
                .ok()
                .filter(|character| !character.is_control())
                .unwrap_or(char::REPLACEMENT_CHARACTER)
        })
        .collect()
}


/// A snapshot name up to its first NUL, shown through `shown_units`.
pub fn snapshot_name(units: &[u16]) -> String {
    let name_units = units.iter().copied().take_while(|unit| *unit != 0).collect::<Vec<u16>>();
    shown_units(&name_units)
}


/// The fixed word of an outcome, as audited.
pub fn outcome_word(outcome: &KillOutcome) -> &'static str {
    match outcome {
        KillOutcome::Killed => "killed",
        KillOutcome::InvalidPid => "invalid_pid",
        KillOutcome::ProtectedPid => "protected_pid",
        KillOutcome::AgentProcess => "agent_process",
        KillOutcome::WrongPlatformIdentity => "wrong_platform_identity",
        KillOutcome::NoSuchProcess => "no_such_process",
        KillOutcome::AccessDenied => "access_denied",
        KillOutcome::OpenFailed(_) => "open_failed",
        KillOutcome::GoneBefore => "gone_before",
        KillOutcome::WaitFailed(_) => "wait_failed",
        KillOutcome::QueryFailed(_) => "query_failed",
        KillOutcome::ProcessChanged => "process_changed",
        KillOutcome::CriticalProcess => "critical_process",
        KillOutcome::CriticalUnknown(_) => "critical_unknown",
        KillOutcome::ImageUnknown => "image_unknown",
        KillOutcome::CriticalImage => "critical_image",
        KillOutcome::ExitedBeforeKill => "exited_before_kill",
        KillOutcome::TerminateFailed(_) => "terminate_failed",
        KillOutcome::SignalledNotExited => "signalled_not_exited",
    }
}


/// Whether the list can take another row under `cap`.
pub fn has_room(list: &ProcessList, cap: usize) -> bool {
    list.entries.len() < cap
}


/// Adds a row; a row with neither a creation time nor an image (the process could not be opened) is also counted in `unreadable`.
pub fn push_entry(mut list: ProcessList, entry: ProcessEntry) -> ProcessList {
    list.unreadable += usize::from(entry.creation_millis.is_none() && entry.image.is_none());
    list.entries.push(entry);
    list
}


/// Counts a row that is cut because the list is full.
pub fn count_omitted(mut list: ProcessList) -> ProcessList {
    list.omitted += 1;
    list
}


/// The u32 code an outcome carries, if any.
pub fn outcome_code(outcome: &KillOutcome) -> Option<u32> {
    match outcome {
        KillOutcome::OpenFailed(code)
        | KillOutcome::WaitFailed(code)
        | KillOutcome::QueryFailed(code)
        | KillOutcome::CriticalUnknown(code)
        | KillOutcome::TerminateFailed(code) => Some(*code),
        _ => None,
    }
}
