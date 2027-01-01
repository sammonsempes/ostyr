#![cfg(windows)]
use crate::process_judge::{
    agent_verdict, boot_verdict, count_omitted, creation_millis, creation_verdict, critical_verdict, failed_terminate_outcome, filetime_ticks,
    filetime_to_unix_millis, has_room, image_verdict, liveness_verdict, open_failure, pid_verdict, push_entry, shown_units, snapshot_name,
    terminated_outcome, win32_code, KILL_EXIT_CODE, KILL_WAIT_MILLIS, MAX_IMAGE_UNITS, MAX_PROCESSES,
};
use crate::session::{raw, windows_error};
use crate::types::{ConsoleError, ExpectedProcess, KillOutcome, ProcessEntry, ProcessIdentity, ProcessList};
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use windows::core::{BOOL, PWSTR};
use windows::Win32::Foundation::{GetLastError, FILETIME};
use windows::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS};
use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows::Win32::System::Threading::{
    GetCurrentProcessId, GetProcessTimes, IsProcessCritical, OpenProcess, QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
    PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
};


const SNAPSHOT_WALK_LIMIT: usize = 1_000_000;


const DIRECTORY_UNITS: usize = 512;


pub(crate) fn open_handle(pid: u32, kill: bool) -> Result<OwnedHandle, u32> {
    let access = if kill {
        PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE
    } else {
        PROCESS_QUERY_LIMITED_INFORMATION
    };
    // SAFETY: opening by id; the call only reads its arguments and a failure is an error code.
    let opened = unsafe { OpenProcess(access, false, pid) };
    let handle = opened.map_err(|error| win32_code(error.code().0))?;
    // SAFETY: the handle was just returned and nothing else owns it.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle.0) })
}


fn wait_millis(handle: &OwnedHandle, millis: u32) -> (u32, u32) {
    // SAFETY: the handle is open for the whole call.
    let waited = unsafe { WaitForSingleObject(raw(handle), millis) };
    // SAFETY: reads the calling thread's last error only.
    let last_error = unsafe { GetLastError() }.0;
    (waited.0, last_error)
}


fn creation_ticks(handle: &OwnedHandle) -> Result<u64, u32> {
    let mut created = FILETIME::default();
    let mut exited = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: the handle is open and the four out pointers are valid for the call.
    let times = unsafe { GetProcessTimes(raw(handle), &mut created, &mut exited, &mut kernel, &mut user) };
    times
        .map(|()| filetime_ticks(created.dwHighDateTime, created.dwLowDateTime))
        .map_err(|error| win32_code(error.code().0))
}


pub(crate) fn image_path(handle: &OwnedHandle, buffer: &mut [u16]) -> Option<String> {
    let mut size = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
    // SAFETY: the buffer is writable for `size` units, which is what the call is told, and the handle is open.
    let queried = unsafe { QueryFullProcessImageNameW(raw(handle), PROCESS_NAME_WIN32, PWSTR(buffer.as_mut_ptr()), &mut size) };
    queried
        .ok()
        .and_then(|()| buffer.get(..usize::try_from(size).unwrap_or(0)))
        .map(shown_units)
}


fn is_critical(handle: &OwnedHandle) -> Result<bool, u32> {
    let mut critical = BOOL(0);
    // SAFETY: the handle is open and the out pointer is valid for the call.
    let queried = unsafe { IsProcessCritical(raw(handle), &mut critical) };
    queried.map(|()| critical.as_bool()).map_err(|error| win32_code(error.code().0))
}


fn system_directory() -> Result<String, u32> {
    let mut buffer = [0u16; DIRECTORY_UNITS];
    // SAFETY: the slice is a valid writable buffer and the call writes at most its length.
    let length = usize::try_from(unsafe { GetSystemDirectoryW(Some(&mut buffer)) }).unwrap_or(0);
    buffer
        .get(..length)
        .filter(|units| !units.is_empty() && length < DIRECTORY_UNITS)
        .map(shown_units)
        .ok_or_else(|| win32_code(windows::core::Error::from_thread().code().0))
}


fn terminate(handle: &OwnedHandle) -> KillOutcome {
    // SAFETY: the handle is open with PROCESS_TERMINATE for the whole call.
    let terminated = unsafe { TerminateProcess(raw(handle), KILL_EXIT_CODE) };
    match terminated {
        Ok(()) => {
            let (waited, last_error) = wait_millis(handle, KILL_WAIT_MILLIS);
            terminated_outcome(waited, last_error)
        }
        Err(error) => {
            let (waited, _) = wait_millis(handle, 0);
            failed_terminate_outcome(win32_code(error.code().0), waited)
        }
    }
}


fn judge_and_kill(pid: u32, expected: &ExpectedProcess) -> Result<KillOutcome, KillOutcome> {
    pid_verdict(pid)?;
    boot_verdict(&expected.boot_id)?;
    let handle = open_handle(pid, true).map_err(open_failure)?;
    let (waited, last_error) = wait_millis(&handle, 0);
    liveness_verdict(waited, last_error)?;
    creation_verdict(creation_millis(creation_ticks(&handle))?, expected.start_millis)?;
    critical_verdict(is_critical(&handle))?;
    let directory = system_directory().map_err(KillOutcome::QueryFailed)?;
    let mut buffer = vec![0u16; MAX_IMAGE_UNITS];
    image_verdict(image_path(&handle, &mut buffer).as_deref(), &directory)?;
    // SAFETY: reads the process id of the caller only.
    agent_verdict(pid, unsafe { GetCurrentProcessId() })?;
    Ok(terminate(&handle))
}


/// One open handle: identity and protected-target checks, then terminate and a wait of at most `KILL_WAIT_MILLIS`; no tree kill, no name, no spawn.
pub fn terminate_judged(pid: u32, expected: &ExpectedProcess) -> KillOutcome {
    judge_and_kill(pid, expected).unwrap_or_else(|outcome| outcome)
}


/// The creation time (Unix milliseconds) and image path of one process, read on one handle.
pub fn process_identity(pid: u32) -> Result<ProcessIdentity, KillOutcome> {
    let handle = open_handle(pid, false).map_err(open_failure)?;
    let creation = creation_millis(creation_ticks(&handle))?;
    let mut buffer = vec![0u16; MAX_IMAGE_UNITS];
    Ok(ProcessIdentity {
        creation_millis: creation,
        image: image_path(&handle, &mut buffer),
    })
}


fn entry_of(row: &PROCESSENTRY32W, buffer: &mut [u16]) -> ProcessEntry {
    let opened = open_handle(row.th32ProcessID, false).ok();
    ProcessEntry {
        pid: row.th32ProcessID,
        parent_pid: row.th32ParentProcessID,
        name: snapshot_name(&row.szExeFile),
        creation_millis: opened
            .as_ref()
            .and_then(|handle| creation_ticks(handle).ok())
            .and_then(filetime_to_unix_millis),
        image: opened.as_ref().and_then(|handle| image_path(handle, buffer)),
    }
}


/// A bounded list: at most `MAX_PROCESSES` rows, the rest counted in `omitted`; the parent pid and the snapshot name are untrusted.
pub fn process_list() -> Result<ProcessList, ConsoleError> {
    // SAFETY: the call takes plain values and returns a new snapshot handle or an error.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }.map_err(|error| windows_error("CreateToolhelp32Snapshot", &error))?;
    // SAFETY: the snapshot handle was just returned and nothing else owns it.
    let owned = unsafe { OwnedHandle::from_raw_handle(snapshot.0) };
    let mut row = PROCESSENTRY32W {
        dwSize: u32::try_from(std::mem::size_of::<PROCESSENTRY32W>()).unwrap_or(0),
        ..Default::default()
    };
    // SAFETY: the snapshot is open and `row` is a valid out structure with `dwSize` set.
    let mut more = unsafe { Process32FirstW(raw(&owned), &mut row) }.is_ok();
    let mut list = ProcessList {
        entries: Vec::new(),
        omitted: 0,
        unreadable: 0,
    };
    let mut buffer = vec![0u16; MAX_IMAGE_UNITS];
    let mut steps = 0;
    while more && steps < SNAPSHOT_WALK_LIMIT {
        list = if has_room(&list, MAX_PROCESSES) {
            push_entry(list, entry_of(&row, &mut buffer))
        } else {
            count_omitted(list)
        };
        steps += 1;
        // SAFETY: the snapshot is open and `row` is a valid out structure with `dwSize` set.
        more = unsafe { Process32NextW(raw(&owned), &mut row) }.is_ok();
    }
    Ok(list)
}
