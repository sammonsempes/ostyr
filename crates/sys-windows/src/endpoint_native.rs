#![cfg(windows)]
use crate::endpoint_judge::{count_row, decide, judge_image, name_matches, pinned_image, record, MAX_SNAPSHOT_ENTRIES};
use crate::native::token_sid;
use crate::process_judge::{snapshot_name, MAX_IMAGE_UNITS};
use crate::process_native::{image_path, open_handle};
use crate::session::raw;
use crate::types::{ProcessError, Tally};
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::path::Path;
use windows::core::Owned;
use windows::Win32::Foundation::{ERROR_NO_MORE_FILES, HANDLE};
use windows::Win32::Security::TOKEN_QUERY;
use windows::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS};
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::Threading::OpenProcessToken;


fn windows_failure(operation: &'static str, error: &windows::core::Error) -> ProcessError {
    ProcessError::Windows {
        operation,
        code: error.code().0.cast_unsigned(),
    }
}


fn token_user(process: &OwnedHandle) -> Option<String> {
    let mut token = HANDLE::default();
    // SAFETY: the process handle is open for the whole call and `token` is a valid out pointer.
    let opened = unsafe { OpenProcessToken(raw(process), TOKEN_QUERY, &mut token) };
    opened.ok().and_then(|()| {
        // SAFETY: the token handle was just returned and nothing else owns it.
        let owned = unsafe { Owned::new(token) };
        token_sid(*owned).ok()
    })
}


fn inspect(pid: u32, pinned: &str, buffer: &mut [u16]) -> crate::types::Candidate {
    match open_handle(pid, false) {
        Ok(handle) => {
            let image = image_path(&handle, buffer);
            decide(judge_image(image.as_deref(), pinned), &|| token_user(&handle))
        }
        Err(_code) => crate::types::Candidate::Skipped,
    }
}


fn step_result(operation: &'static str, step: windows::core::Result<()>) -> Result<bool, ProcessError> {
    match step {
        Ok(()) => Ok(true),
        Err(error) if error.code() == ERROR_NO_MORE_FILES.to_hresult() => Ok(false),
        Err(error) => Err(windows_failure(operation, &error)),
    }
}


fn first_row(snapshot: &OwnedHandle, row: &mut PROCESSENTRY32W) -> Result<bool, ProcessError> {
    // SAFETY: the snapshot is open and `row` is a valid out structure with `dwSize` set.
    let step = unsafe { Process32FirstW(raw(snapshot), row) };
    step_result("Process32FirstW", step)
}


fn next_row(snapshot: &OwnedHandle, row: &mut PROCESSENTRY32W) -> Result<bool, ProcessError> {
    // SAFETY: the snapshot is open and `row` is a valid out structure with `dwSize` set.
    let step = unsafe { Process32NextW(raw(snapshot), row) };
    step_result("Process32NextW", step)
}


/// The pids of the processes at the Win32 image path `image` (ASCII case-insensitive) whose token user is SYSTEM; over a cap is an error, never a cut list.
pub fn endpoint_pids(image: &Path) -> Result<Vec<u32>, ProcessError> {
    let pinned = pinned_image(image)?;
    // SAFETY: the call takes plain values and returns a new snapshot handle or an error.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }.map_err(|error| windows_failure("CreateToolhelp32Snapshot", &error))?;
    // SAFETY: the snapshot handle was just returned and nothing else owns it.
    let owned = unsafe { OwnedHandle::from_raw_handle(snapshot.0) };
    let mut row = PROCESSENTRY32W {
        dwSize: u32::try_from(std::mem::size_of::<PROCESSENTRY32W>()).unwrap_or(0),
        ..Default::default()
    };
    let mut buffer = vec![0u16; MAX_IMAGE_UNITS];
    let mut tally = Tally::default();
    let mut more = first_row(&owned, &mut row)?;
    while more && tally.scanned <= MAX_SNAPSHOT_ENTRIES {
        tally = count_row(tally)?;
        if name_matches(&snapshot_name(&row.szExeFile), &pinned) {
            let candidate = inspect(row.th32ProcessID, &pinned, &mut buffer);
            tally = record(tally, row.th32ProcessID, candidate)?;
        }
        more = next_row(&owned, &mut row)?;
    }
    let skipped = tally.skipped;
    tracing::debug!(skipped, "endpoint processes skipped by the identity rule");
    Ok(tally.pids)
}


/// The session id a process runs in.
pub fn session_of(pid: u32) -> Result<u32, ProcessError> {
    let mut session = 0;
    // SAFETY: `session` is a valid out pointer for the call.
    unsafe { ProcessIdToSessionId(pid, &mut session) }.map_err(|error| windows_failure("ProcessIdToSessionId", &error))?;
    Ok(session)
}
