#![cfg(windows)]
//! Probes for the tests of `session`; the agent never calls them.
use std::ffi::c_void;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::atomic::{AtomicBool, Ordering};
use windows::core::{Owned, PCWSTR, PWSTR};
use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows::Wdk::System::Registry::{NtCreateKey, NtDeleteKey, NtSetValueKey};
use windows::Win32::Foundation::{GetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT, WAIT_TIMEOUT};
use windows::Win32::Foundation::{ERROR_SUCCESS, OBJ_CASE_INSENSITIVE, UNICODE_STRING};
use windows::Win32::Storage::FileSystem::{GetFileType, FILE_TYPE_PIPE};
use windows::Win32::System::Registry::{
    RegCreateKeyExW, RegDeleteTreeW, RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_SET_VALUE, KEY_WOW64_64KEY,
    REG_BINARY, REG_OPTION_VOLATILE,
};
use windows::Win32::System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE};


/// Whether a process with this id exists and has not ended (`OpenProcess` plus a zero wait); a process that cannot be opened counts as gone.
pub fn process_is_running(process_id: u32) -> bool {
    // SAFETY: opening by id with SYNCHRONIZE only; a failure is a process that is gone or not ours.
    let opened = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, process_id) };
    opened
        .map(|handle| {
            // SAFETY: the handle was just opened and nothing else owns it.
            let owned = unsafe { OwnedHandle::from_raw_handle(handle.0) };
            // SAFETY: the handle is open for the whole call.
            let waited = unsafe { WaitForSingleObject(HANDLE(owned.as_raw_handle()), 0) };
            waited == WAIT_TIMEOUT
        })
        .unwrap_or(false)
}


/// Whether this process holds an inheritable pipe handle with this numeric value (a probe only: nothing is read, written or kept).
pub fn holds_inheritable_pipe(handle_value: usize) -> bool {
    let handle = HANDLE(std::ptr::with_exposed_provenance_mut::<c_void>(handle_value));
    let mut flags = 0;
    // SAFETY: the call only reads the flags of a handle value of this process and writes the out pointer; an invalid value is an error.
    let queried = unsafe { GetHandleInformation(handle, &mut flags) };
    // SAFETY: the call only reads the type of a handle value of this process; an invalid value gives the unknown type.
    let kind = unsafe { GetFileType(handle) };
    queried.is_ok() && flags & HANDLE_FLAG_INHERIT.0 != 0 && kind == FILE_TYPE_PIPE
}


const KEY_PREFIX: &str = "SOFTWARE\\";


const FLIP_PERIOD: u64 = 2;


const MAX_FLIPS: u64 = 10_000_000;


/// A volatile key under `HKLM\SOFTWARE` made for a test, deleted with its subkeys when dropped; `path` is the subkey path `read_registry_key` takes.
pub struct ProbeKey {
    handle: Owned<HKEY>,
    pub path: String,
}


impl Drop for ProbeKey {
    fn drop(&mut self) {
        let wide = wide_nul(&self.path);
        // SAFETY: `wide` is NUL terminated and outlives the call.
        let status = unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, PCWSTR(wide.as_ptr())) };
        if status != ERROR_SUCCESS {
            tracing::debug!(code = status.0, "probe key delete failed");
        }
    }
}


/// A subkey made by `create_subkey`, deleted through its own handle when dropped (a recursive delete by name cannot reach a name holding a NUL).
pub struct ProbeSubkey {
    handle: Owned<windows::Win32::Foundation::HANDLE>,
}


impl Drop for ProbeSubkey {
    fn drop(&mut self) {
        // SAFETY: the subkey handle is open for the whole call; the key is deleted when its last handle closes.
        let status = unsafe { NtDeleteKey(*self.handle) };
        if status.is_err() {
            tracing::debug!(code = status.0, "probe subkey delete failed");
        }
    }
}


fn wide_nul(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}


fn name_string(units: &mut [u16]) -> Result<UNICODE_STRING, u32> {
    let bytes = u16::try_from(std::mem::size_of_val(units)).map_err(|_| u32::MAX)?;
    Ok(UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: PWSTR(units.as_mut_ptr()),
    })
}


/// Creates the volatile key `HKLM\SOFTWARE\<name>` (64-bit view); the error is the Win32 code.
pub fn create_probe_key(name: &str) -> Result<ProbeKey, u32> {
    let path = format!("{KEY_PREFIX}{name}");
    let wide = wide_nul(&path);
    let mut raw = HKEY::default();
    // SAFETY: `wide` is NUL terminated and outlives the call; `raw` is a valid out pointer, owned by the guard below on success.
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(wide.as_ptr()),
            None,
            PCWSTR::null(),
            REG_OPTION_VOLATILE,
            KEY_ALL_ACCESS | KEY_WOW64_64KEY,
            None,
            &mut raw,
            None,
        )
    };
    (status == ERROR_SUCCESS).then_some(()).ok_or(status.0)?;
    // SAFETY: the key was just created or opened and nothing else owns the handle.
    let handle = unsafe { Owned::new(raw) };
    Ok(ProbeKey { handle, path })
}


/// Sets a `REG_BINARY` value through `NtSetValueKey`, whose name is counted UTF-16 and may hold a NUL; the error is the NTSTATUS.
pub fn set_binary_value(key: &ProbeKey, name_units: &[u16], data: &[u8]) -> Result<(), u32> {
    let mut units = name_units.to_vec();
    let name = name_string(&mut units)?;
    let length = u32::try_from(data.len()).map_err(|_| u32::MAX)?;
    // SAFETY: the key handle is open; `name` points into `units`, and `data` is readable for `length` bytes, both alive for the call.
    let status = unsafe {
        NtSetValueKey(
            windows::Win32::Foundation::HANDLE(key.handle.0),
            &name,
            None,
            REG_BINARY.0,
            Some(data.as_ptr().cast()),
            length,
        )
    };
    status.is_ok().then_some(()).ok_or(status.0.cast_unsigned())
}


/// Creates a volatile subkey through `NtCreateKey`, whose name is counted UTF-16 and may hold a NUL; the error is the NTSTATUS.
pub fn create_subkey(key: &ProbeKey, name_units: &[u16]) -> Result<ProbeSubkey, u32> {
    let mut units = name_units.to_vec();
    let name = name_string(&mut units)?;
    let attributes = OBJECT_ATTRIBUTES {
        Length: u32::try_from(std::mem::size_of::<OBJECT_ATTRIBUTES>()).map_err(|_| u32::MAX)?,
        RootDirectory: windows::Win32::Foundation::HANDLE(key.handle.0),
        ObjectName: &name,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: std::ptr::null(),
        SecurityQualityOfService: std::ptr::null(),
    };
    let mut raw = windows::Win32::Foundation::HANDLE::default();
    // SAFETY: `attributes` points at `name` and the key handle, alive for the call; `raw` is a valid out pointer.
    let status = unsafe { NtCreateKey(&mut raw, KEY_ALL_ACCESS.0, &attributes, None, None, REG_OPTION_VOLATILE.0, None) };
    status.is_ok().then_some(()).ok_or(status.0.cast_unsigned())?;
    // SAFETY: the subkey handle was just created and nothing else owns it.
    let handle = unsafe { Owned::new(raw) };
    Ok(ProbeSubkey { handle })
}


/// Rewrites the value `name` of the key at `path` alternately with `small` and `large` until `stop` is set; returns the number of writes made, at most `MAX_FLIPS`.
pub fn flip_value(path: &str, name: &str, small: &[u8], large: &[u8], stop: &AtomicBool) -> Result<u64, u32> {
    let wide_path = wide_nul(path);
    let wide_name = wide_nul(name);
    let mut raw = HKEY::default();
    // SAFETY: `wide_path` is NUL terminated and outlives the call; `raw` is a valid out pointer, owned by the guard below on success.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(wide_path.as_ptr()),
            None,
            KEY_SET_VALUE | KEY_WOW64_64KEY,
            &mut raw,
        )
    };
    (status == ERROR_SUCCESS).then_some(()).ok_or(status.0)?;
    // SAFETY: the key was just opened and nothing else owns it.
    let key = unsafe { Owned::new(raw) };
    (0..MAX_FLIPS)
        .take_while(|_| !stop.load(Ordering::Relaxed))
        .try_fold(0u64, |written, index| {
            let data = if index % FLIP_PERIOD == 0 { small } else { large };
            // SAFETY: the key is open, `wide_name` is NUL terminated and `data` is readable, all alive for the call.
            let written_status = unsafe { RegSetValueExW(*key, PCWSTR(wide_name.as_ptr()), None, REG_BINARY, Some(data)) };
            (written_status == ERROR_SUCCESS).then_some(written + 1).ok_or(written_status.0)
        })
}
