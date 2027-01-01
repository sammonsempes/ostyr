#![cfg(windows)]
use crate::deadline::{run_bounded, spawn_thread};
use crate::restart_key_name::restart_key_path;
use crate::sysmon_layout::to_wide_nul;
use crate::sysmon_read::from_bounded;
use crate::types::SysmonReadError;
use std::time::Duration;
use windows::core::{Owned, PCWSTR};
use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, WIN32_ERROR};
use windows::Win32::System::Registry::{
    RegCreateKeyExW, RegDeleteKeyExW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, REG_CREATED_NEW_KEY,
    REG_CREATE_KEY_DISPOSITION, REG_OPTION_VOLATILE,
};


fn bounded<Answer: Send + 'static>(
    digest: &str,
    deadline: Duration,
    work: fn(&[u16]) -> Result<Answer, SysmonReadError>,
) -> Result<Answer, SysmonReadError> {
    let wide = to_wide_nul(&restart_key_path(digest)?);
    run_bounded(deadline, spawn_thread, Box::new(move || work(&wide))).map_err(from_bounded)?
}


/// Only "file not found" says that a key is not there; every other failure keeps its code.
fn is_there(status: WIN32_ERROR, operation: &'static str) -> Result<bool, SysmonReadError> {
    match status {
        ERROR_SUCCESS => Ok(true),
        ERROR_FILE_NOT_FOUND => Ok(false),
        other => Err(SysmonReadError::Windows { operation, code: other.0 }),
    }
}


/// Makes the volatile key of a digest (64-bit view), which Windows drops at a restart and only there; a key that is already there is a failure, since its option would be ignored.
pub fn make_restart_key(digest: &str, deadline: Duration) -> Result<(), SysmonReadError> {
    bounded(digest, deadline, make_now)
}


fn make_now(wide_path: &[u16]) -> Result<(), SysmonReadError> {
    let operation = "RegCreateKeyExW";
    let mut raw = HKEY::default();
    let mut disposition = REG_CREATE_KEY_DISPOSITION::default();
    // SAFETY: `wide_path` is NUL terminated and outlives the call; `raw` and `disposition` are valid out pointers, `raw` owned by the guard below on success.
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(wide_path.as_ptr()),
            None,
            PCWSTR::null(),
            REG_OPTION_VOLATILE,
            KEY_READ | KEY_WOW64_64KEY,
            None,
            &mut raw,
            Some(&mut disposition),
        )
    };
    let failure = |code: WIN32_ERROR| SysmonReadError::Windows { operation, code: code.0 };
    (status == ERROR_SUCCESS).then_some(()).ok_or_else(|| failure(status))?;
    // SAFETY: the key was just made or opened and nothing else owns the handle.
    let _key = unsafe { Owned::new(raw) };
    (disposition == REG_CREATED_NEW_KEY)
        .then_some(())
        .ok_or_else(|| failure(ERROR_ALREADY_EXISTS))
}


/// Whether the key of a digest is there; a look that fails is an error, never an answer.
pub fn restart_key_exists(digest: &str, deadline: Duration) -> Result<bool, SysmonReadError> {
    bounded(digest, deadline, exists_now)
}


fn exists_now(wide_path: &[u16]) -> Result<bool, SysmonReadError> {
    let mut raw = HKEY::default();
    // SAFETY: `wide_path` is NUL terminated and outlives the call; `raw` is a valid out pointer, owned by the guard below on success.
    let status = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(wide_path.as_ptr()), None, KEY_READ | KEY_WOW64_64KEY, &mut raw) };
    let there = is_there(status, "RegOpenKeyExW")?;
    if there {
        // SAFETY: the key was just opened and nothing else owns it.
        drop(unsafe { Owned::new(raw) });
    }
    Ok(there)
}


/// Deletes the key of a digest; one that is not there is gone already.
pub fn delete_restart_key(digest: &str, deadline: Duration) -> Result<(), SysmonReadError> {
    bounded(digest, deadline, delete_now)
}


fn delete_now(wide_path: &[u16]) -> Result<(), SysmonReadError> {
    // SAFETY: `wide_path` is NUL terminated and outlives the call.
    let status = unsafe { RegDeleteKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(wide_path.as_ptr()), KEY_WOW64_64KEY.0, None) };
    is_there(status, "RegDeleteKeyExW").map(drop)
}
