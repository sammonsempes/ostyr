#![cfg(windows)]
use crate::deadline::{run_bounded, spawn_thread};
use crate::descriptor::parse_descriptor;
use crate::sysmon_layout::{
    failure_code, parse_filter_entry, parse_instance_entry, parse_service_config, split_multi_sz, status_state, to_wide_nul, windows_failure,
    words_to_bytes,
};
use crate::sysmon_read::{
    check_count, check_key_path, check_service_name, check_size, collect_bounded, entry_text, from_bounded, is_fixed_drive, machine_from_code,
    service_state_from_code, settle, split_entries, start_type_from_code, utf16_text, volume_dos_name, MAX_DESCRIPTOR_BYTES, MAX_FILTER_INSTANCES,
    MAX_FILTER_NAME_UNITS, MAX_LOADED_FILTERS, MAX_REGISTRY_VALUES, MAX_SUBKEYS, MAX_SUBKEY_NAME_UNITS, MAX_VALUE_BYTES, MAX_VALUE_NAME_UNITS,
    MAX_VOLUMES, UNIT_BYTES, UNIT_UTF16,
};
use crate::types::{
    FilterInstance, FixedVolume, LoadedFilter, NativeMachine, RefusedEntry, RegistryPass, RegistrySnapshot, RegistryValue, ServiceInfo,
    SysmonReadError, ValueEntry,
};
use std::time::Duration;
use windows::core::{Owned, PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, FILETIME, HANDLE, WIN32_ERROR};
use windows::Win32::Security::{DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
use windows::Win32::Storage::FileSystem::{
    FindFirstVolumeW, FindNextVolumeW, FindVolumeClose, GetDriveTypeW, GetVolumePathNamesForVolumeNameW, QueryDosDeviceW,
};
use windows::Win32::Storage::InstallableFileSystems::{
    FilterAggregateStandardInformation, FilterFindClose, FilterFindFirst, FilterFindNext, FilterInstanceFindClose, FilterInstanceFindFirst,
    FilterInstanceFindNext, InstanceAggregateStandardInformation,
};
use windows::Win32::System::Registry::{
    RegEnumKeyExW, RegEnumValueW, RegGetKeySecurity, RegOpenKeyExW, RegQueryInfoKeyW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY,
};
use windows::Win32::System::Services::{
    OpenSCManagerW, OpenServiceW, QueryServiceConfigW, QueryServiceStatusEx, QUERY_SERVICE_CONFIGW, SC_HANDLE, SC_MANAGER_CONNECT,
    SC_STATUS_PROCESS_INFO, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_STATUS_PROCESS,
};
use windows::Win32::System::SystemInformation::IMAGE_FILE_MACHINE;
use windows::Win32::System::Threading::{GetCurrentProcess, IsWow64Process2};


const WORD_BYTES: usize = std::mem::size_of::<u64>();


const FILTER_BUFFER_WORDS: usize = 4096 / WORD_BYTES;


const VOLUME_NAME_UNITS: usize = 64;


const MOUNT_BUFFER_UNITS: usize = 2048;


const DEVICE_BUFFER_UNITS: usize = 512;


const CONFIG_BUFFER_BYTES: u32 = 8_192;


const MAX_ENUMERATION_STEPS: usize = 256;


const HRESULT_NO_MORE_ITEMS: u32 = 0x8007_0103;


const HRESULT_NO_MORE_FILES: u32 = 0x8007_0012;


const ERROR_INSUFFICIENT_BUFFER: u32 = 122;


struct FindGuard {
    handle: HANDLE,
    close: fn(HANDLE),
}


impl Drop for FindGuard {
    fn drop(&mut self) {
        (self.close)(self.handle);
    }
}


fn close_filter_find(handle: HANDLE) {
    // SAFETY: the handle came from a successful `FilterFindFirst` and is closed once, by its guard.
    let closed = unsafe { FilterFindClose(handle) };
    closed.unwrap_or_else(|error| tracing::debug!(code = error.code().0, "FilterFindClose failed"));
}


fn close_instance_find(handle: HANDLE) {
    // SAFETY: the handle came from a successful `FilterInstanceFindFirst` and is closed once, by its guard.
    let closed = unsafe { FilterInstanceFindClose(handle) };
    closed.unwrap_or_else(|error| tracing::debug!(code = error.code().0, "FilterInstanceFindClose failed"));
}


fn close_volume_find(handle: HANDLE) {
    // SAFETY: the handle came from a successful `FindFirstVolumeW` and is closed once, by its guard.
    let closed = unsafe { FindVolumeClose(handle) };
    closed.unwrap_or_else(|error| tracing::debug!(code = error.code().0, "FindVolumeClose failed"));
}


fn bounded<Answer: Send + 'static>(
    deadline: Duration,
    work: impl FnOnce() -> Result<Answer, SysmonReadError> + Send + 'static,
) -> Result<Answer, SysmonReadError> {
    run_bounded(deadline, spawn_thread, Box::new(work)).map_err(from_bounded)?
}


fn check_status(status: WIN32_ERROR, operation: &'static str, what: &'static str) -> Result<(), SysmonReadError> {
    (status == ERROR_SUCCESS)
        .then_some(())
        .ok_or_else(|| windows_failure(operation, what, status.0))
}


fn windows_error(operation: &'static str, what: &'static str, error: &windows::core::Error) -> SysmonReadError {
    windows_failure(operation, what, failure_code(error.code().0.cast_unsigned()))
}


fn filetime_ticks(time: &FILETIME) -> u64 {
    (u64::from(time.dwHighDateTime) << u32::BITS) | u64::from(time.dwLowDateTime)
}


fn is_no_more(error: &windows::core::Error) -> bool {
    matches!(error.code().0.cast_unsigned(), HRESULT_NO_MORE_ITEMS | HRESULT_NO_MORE_FILES)
}


/// The state, start type and raw `ImagePath` of a service (SCM, query rights only), bounded by `deadline`.
pub fn read_service(name: &str, deadline: Duration) -> Result<ServiceInfo, SysmonReadError> {
    check_service_name(name)?;
    let wide = to_wide_nul(name);
    bounded(deadline, move || service_now(&wide))
}


fn service_now(wide_name: &[u16]) -> Result<ServiceInfo, SysmonReadError> {
    // SAFETY: both names are null (local machine, active database); a successful handle is owned by the guard below.
    let manager = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
        .map_err(|error| windows_error("OpenSCManagerW", "service manager", &error))?;
    // SAFETY: the manager handle was just opened and nothing else owns it.
    let manager_guard = unsafe { Owned::new(manager) };
    // SAFETY: `wide_name` is NUL terminated and outlives the call; the manager handle is open.
    let service = unsafe { OpenServiceW(*manager_guard, PCWSTR(wide_name.as_ptr()), SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS) }
        .map_err(|error| windows_error("OpenServiceW", "service", &error))?;
    // SAFETY: the service handle was just opened and nothing else owns it.
    let service_guard = unsafe { Owned::new(service) };
    let state = service_state(*service_guard)?;
    let (service_type, start_type, image_path) = service_config(*service_guard)?;
    Ok(ServiceInfo {
        state: service_state_from_code(state),
        start_type: start_type_from_code(start_type),
        service_type,
        image_path,
    })
}


fn service_state(service: SC_HANDLE) -> Result<u32, SysmonReadError> {
    let mut buffer = [0u8; std::mem::size_of::<SERVICE_STATUS_PROCESS>()];
    let mut needed = 0;
    // SAFETY: `buffer` holds the `SERVICE_STATUS_PROCESS` bytes the call fills and `needed` is a valid out pointer.
    unsafe { QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, Some(&mut buffer), &mut needed) }
        .map_err(|error| windows_error("QueryServiceStatusEx", "service status", &error))?;
    status_state(&buffer)
}


fn service_config(service: SC_HANDLE) -> Result<(u32, u32, String), SysmonReadError> {
    let words = usize::try_from(CONFIG_BUFFER_BYTES).map_err(|_| SysmonReadError::Malformed { what: "config buffer" })? / WORD_BYTES;
    let mut buffer = vec![0u64; words];
    let mut needed = 0;
    // SAFETY: the buffer holds `CONFIG_BUFFER_BYTES` writable bytes aligned for the structure and `needed` is a valid out pointer.
    unsafe {
        QueryServiceConfigW(
            service,
            Some(buffer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>()),
            CONFIG_BUFFER_BYTES,
            &mut needed,
        )
    }
    .map_err(|error| windows_error("QueryServiceConfigW", "service config", &error))?;
    let base = buffer.as_ptr().addr();
    parse_service_config(&words_to_bytes(&buffer), base)
}


/// A consistent read of `HKEY_LOCAL_MACHINE\<subkey>` (64-bit view): values, subkey names, `LastWriteTime` and the key's owner and DACL, bounded by `deadline`.
pub fn read_registry_key(subkey: &str, deadline: Duration) -> Result<RegistrySnapshot, SysmonReadError> {
    check_key_path(subkey)?;
    let wide = to_wide_nul(subkey);
    bounded(deadline, move || registry_now(&wide))
}


struct KeyInfo {
    subkeys: u32,
    max_subkey_units: u32,
    values: u32,
    max_name_units: u32,
    max_value_bytes: u32,
    last_write: u64,
}


fn registry_now(wide_path: &[u16]) -> Result<RegistrySnapshot, SysmonReadError> {
    let mut raw = HKEY::default();
    // SAFETY: `wide_path` is NUL terminated and outlives the call; `raw` is a valid out pointer, owned by the guard below on success.
    let status = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(wide_path.as_ptr()), None, KEY_READ | KEY_WOW64_64KEY, &mut raw) };
    check_status(status, "RegOpenKeyExW", "registry key")?;
    // SAFETY: the key was just opened and nothing else owns it.
    let key = unsafe { Owned::new(raw) };
    let pass = settle(&mut || read_pass(*key))?;
    let descriptor = key_descriptor(*key)?;
    Ok(RegistrySnapshot {
        last_write: pass.after,
        values: pass.values,
        subkeys: pass.subkeys,
        refused: pass.refused,
        descriptor,
    })
}


fn key_info(key: HKEY) -> Result<KeyInfo, SysmonReadError> {
    let mut info = KeyInfo {
        subkeys: 0,
        max_subkey_units: 0,
        values: 0,
        max_name_units: 0,
        max_value_bytes: 0,
        last_write: 0,
    };
    let mut time = FILETIME::default();
    // SAFETY: every out pointer refers to a live local; the optional ones left out are `None`.
    let status = unsafe {
        RegQueryInfoKeyW(
            key,
            None,
            None,
            None,
            Some(&mut info.subkeys),
            Some(&mut info.max_subkey_units),
            None,
            Some(&mut info.values),
            Some(&mut info.max_name_units),
            Some(&mut info.max_value_bytes),
            None,
            Some(&mut time),
        )
    };
    check_status(status, "RegQueryInfoKeyW", "registry key")?;
    info.last_write = filetime_ticks(&time);
    Ok(info)
}


fn to_usize(value: u32, what: &'static str) -> Result<usize, SysmonReadError> {
    usize::try_from(value).map_err(|_| SysmonReadError::Malformed { what })
}


fn read_pass(key: HKEY) -> Result<RegistryPass, SysmonReadError> {
    let before = key_info(key)?;
    check_count(to_usize(before.values, "value count")?, MAX_REGISTRY_VALUES, "registry values")?;
    check_size(
        to_usize(before.max_name_units, "name length")?,
        MAX_VALUE_NAME_UNITS,
        "registry value name",
        UNIT_UTF16,
    )?;
    check_size(
        to_usize(before.max_value_bytes, "value length")?,
        MAX_VALUE_BYTES,
        "registry value data",
        UNIT_BYTES,
    )?;
    check_count(to_usize(before.subkeys, "subkey count")?, MAX_SUBKEYS, "registry subkeys")?;
    check_size(
        to_usize(before.max_subkey_units, "subkey length")?,
        MAX_SUBKEY_NAME_UNITS,
        "registry subkey name",
        UNIT_UTF16,
    )?;
    let (values, refused_values) = split_entries(read_values(key, to_usize(before.max_value_bytes, "value length")?)?);
    let (subkeys, refused_subkeys) = split_entries(read_subkeys(key)?);
    let after = key_info(key)?;
    Ok(RegistryPass {
        before: before.last_write,
        after: after.last_write,
        values,
        subkeys,
        refused: refused_values.into_iter().chain(refused_subkeys).collect(),
    })
}


fn read_values(key: HKEY, max_value_bytes: usize) -> Result<Vec<ValueEntry>, SysmonReadError> {
    let limit = u32::try_from(MAX_REGISTRY_VALUES).map_err(|_| SysmonReadError::Malformed { what: "value cap" })?;
    let mut name = vec![0u16; MAX_VALUE_NAME_UNITS + 1];
    let mut data = vec![0u8; max_value_bytes.max(1)];
    let entries = (0..=limit)
        .map(|index| value_at(key, index, &mut name, &mut data))
        .map_while(Result::transpose);
    collect_bounded(entries, MAX_REGISTRY_VALUES, "registry values")
}


fn value_at(key: HKEY, index: u32, name: &mut [u16], data: &mut [u8]) -> Result<Option<ValueEntry>, SysmonReadError> {
    let mut name_units = u32::try_from(name.len()).map_err(|_| SysmonReadError::Malformed { what: "name buffer" })?;
    let mut data_bytes = u32::try_from(data.len()).map_err(|_| SysmonReadError::Malformed { what: "data buffer" })?;
    let mut kind = 0;
    // SAFETY: the name and data buffers are writable for the lengths passed and the three out pointers refer to live locals.
    let status = unsafe {
        RegEnumValueW(
            key,
            index,
            Some(PWSTR(name.as_mut_ptr())),
            &mut name_units,
            None,
            Some(&mut kind),
            Some(data.as_mut_ptr()),
            Some(&mut data_bytes),
        )
    };
    let finished = status == ERROR_NO_MORE_ITEMS;
    let grown = status == ERROR_MORE_DATA;
    let entry = if finished {
        None
    } else {
        (!grown).then_some(()).ok_or(SysmonReadError::Grew {
            what: "registry value or name",
        })?;
        check_status(status, "RegEnumValueW", "registry value")?;
        let units = name
            .get(..to_usize(name_units, "name length")?)
            .ok_or(SysmonReadError::Malformed { what: "name length" })?;
        let bytes = data
            .get(..to_usize(data_bytes, "data length")?)
            .ok_or(SysmonReadError::Malformed { what: "data length" })?;
        Some(
            entry_text(units, MAX_VALUE_NAME_UNITS, "registry value name", index).map(|text| RegistryValue {
                name: text,
                kind,
                data: bytes.to_vec(),
            }),
        )
    };
    Ok(entry)
}


fn read_subkeys(key: HKEY) -> Result<Vec<Result<String, RefusedEntry>>, SysmonReadError> {
    let limit = u32::try_from(MAX_SUBKEYS).map_err(|_| SysmonReadError::Malformed { what: "subkey cap" })?;
    let mut name = vec![0u16; MAX_SUBKEY_NAME_UNITS + 1];
    let entries = (0..=limit).map(|index| subkey_at(key, index, &mut name)).map_while(Result::transpose);
    collect_bounded(entries, MAX_SUBKEYS, "registry subkeys")
}


fn subkey_at(key: HKEY, index: u32, name: &mut [u16]) -> Result<Option<Result<String, RefusedEntry>>, SysmonReadError> {
    let mut name_units = u32::try_from(name.len()).map_err(|_| SysmonReadError::Malformed { what: "name buffer" })?;
    // SAFETY: the name buffer is writable for the length passed and the length is a valid in-out pointer.
    let status = unsafe { RegEnumKeyExW(key, index, Some(PWSTR(name.as_mut_ptr())), &mut name_units, None, None, None, None) };
    let finished = status == ERROR_NO_MORE_ITEMS;
    let entry = if finished {
        None
    } else {
        (status != ERROR_MORE_DATA).then_some(()).ok_or(SysmonReadError::Grew {
            what: "registry subkey name",
        })?;
        check_status(status, "RegEnumKeyExW", "registry subkey")?;
        let units = name
            .get(..to_usize(name_units, "name length")?)
            .ok_or(SysmonReadError::Malformed { what: "name length" })?;
        Some(entry_text(units, MAX_SUBKEY_NAME_UNITS, "registry subkey name", index))
    };
    Ok(entry)
}


fn key_descriptor(key: HKEY) -> Result<crate::types::ParsedDescriptor, SysmonReadError> {
    let information = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let mut needed = 0;
    // SAFETY: no buffer is passed, so the call only reports the size it needs.
    let probe = unsafe { RegGetKeySecurity(key, information, None, &mut needed) };
    (probe.0 == ERROR_INSUFFICIENT_BUFFER)
        .then_some(())
        .ok_or_else(|| windows_failure("RegGetKeySecurity", "key security", probe.0))?;
    let size = to_usize(needed, "descriptor length")?;
    check_size(size, MAX_DESCRIPTOR_BYTES, "key security descriptor", UNIT_BYTES)?;
    let mut buffer = vec![0u64; size.div_ceil(WORD_BYTES)];
    // SAFETY: the buffer holds at least `needed` writable bytes, aligned for a descriptor, and `needed` is a valid in-out pointer.
    let status = unsafe { RegGetKeySecurity(key, information, Some(PSECURITY_DESCRIPTOR(buffer.as_mut_ptr().cast())), &mut needed) };
    check_status(status, "RegGetKeySecurity", "key security")?;
    let bytes = words_to_bytes(&buffer);
    let used = bytes
        .get(..to_usize(needed, "descriptor length")?)
        .ok_or(SysmonReadError::Malformed { what: "descriptor length" })?;
    Ok(parse_descriptor(used)?)
}


/// Every fixed local volume with its mount points and NT device name, bounded by `deadline`.
pub fn list_fixed_volumes(deadline: Duration) -> Result<Vec<FixedVolume>, SysmonReadError> {
    bounded(deadline, volumes_now)
}


fn volumes_now() -> Result<Vec<FixedVolume>, SysmonReadError> {
    let mut name = vec![0u16; VOLUME_NAME_UNITS];
    // SAFETY: the buffer is writable for its length; a successful handle is closed once by the guard below.
    let handle = unsafe { FindFirstVolumeW(&mut name) }.map_err(|error| windows_error("FindFirstVolumeW", "volume list", &error))?;
    let guard = FindGuard {
        handle,
        close: close_volume_find,
    };
    let mut paths = Vec::new();
    let mut more = true;
    while more && paths.len() <= MAX_VOLUMES {
        paths.push(utf16_text(&name, VOLUME_NAME_UNITS, "volume path")?);
        // SAFETY: the handle is open (held by `guard`) and the buffer is writable for its length.
        let next = unsafe { FindNextVolumeW(guard.handle, &mut name) };
        more = next.map(|()| true).or_else(|error| {
            if is_no_more(&error) {
                Ok(false)
            } else {
                Err(windows_error("FindNextVolumeW", "volume list", &error))
            }
        })?;
    }
    check_count(paths.len(), MAX_VOLUMES, "volumes")?;
    let volumes = paths
        .iter()
        .map(|path| fixed_volume(path))
        .collect::<Result<Vec<Option<FixedVolume>>, SysmonReadError>>()?;
    Ok(volumes.into_iter().flatten().collect())
}


fn fixed_volume(guid_path: &str) -> Result<Option<FixedVolume>, SysmonReadError> {
    let wide = to_wide_nul(guid_path);
    // SAFETY: `wide` is NUL terminated and outlives the call.
    let drive_type = unsafe { GetDriveTypeW(PCWSTR(wide.as_ptr())) };
    let volume = if is_fixed_drive(drive_type) {
        Some(FixedVolume {
            guid_path: guid_path.to_owned(),
            mount_points: mount_points(&wide)?,
            device: device_name(guid_path)?,
        })
    } else {
        None
    };
    Ok(volume)
}


fn mount_points(wide_path: &[u16]) -> Result<Vec<String>, SysmonReadError> {
    let mut buffer = vec![0u16; MOUNT_BUFFER_UNITS];
    let mut needed = 0;
    // SAFETY: `wide_path` is NUL terminated; the buffer is writable for its length and `needed` is a valid out pointer.
    unsafe { GetVolumePathNamesForVolumeNameW(PCWSTR(wide_path.as_ptr()), Some(&mut buffer), &mut needed) }
        .map_err(|error| windows_error("GetVolumePathNamesForVolumeNameW", "volume mount points", &error))?;
    split_multi_sz(&buffer, "mount points")
}


fn device_name(guid_path: &str) -> Result<String, SysmonReadError> {
    let wide = to_wide_nul(&volume_dos_name(guid_path)?);
    let mut buffer = vec![0u16; DEVICE_BUFFER_UNITS];
    // SAFETY: `wide` is NUL terminated and the buffer is writable for its length.
    let written = unsafe { QueryDosDeviceW(PCWSTR(wide.as_ptr()), Some(&mut buffer)) };
    (written != 0)
        .then_some(())
        .ok_or_else(|| windows_error("QueryDosDeviceW", "volume device", &windows::core::Error::from_thread()))?;
    utf16_text(&buffer, MAX_FILTER_NAME_UNITS, "volume device")
}


/// Every loaded minifilter with its altitude, bounded by `deadline`.
pub fn list_loaded_filters(deadline: Duration) -> Result<Vec<LoadedFilter>, SysmonReadError> {
    bounded(deadline, || {
        let entries = enumerate(
            |buffer, returned| {
                let mut handle = HANDLE::default();
                let size = buffer_bytes(buffer)?;
                // SAFETY: the buffer is writable for `size` bytes and the out pointers refer to live locals.
                unsafe {
                    FilterFindFirst(
                        FilterAggregateStandardInformation,
                        buffer.as_mut_ptr().cast(),
                        size,
                        returned,
                        &mut handle,
                    )
                }
                .map(|()| FindGuard {
                    handle,
                    close: close_filter_find,
                })
                .map_err(|error| error_kept(&error))
            },
            |guard, buffer, returned| {
                let size = buffer_bytes(buffer)?;
                // SAFETY: the handle is open (held by the guard) and the buffer is writable for `size` bytes.
                unsafe {
                    FilterFindNext(
                        guard.handle,
                        FilterAggregateStandardInformation,
                        buffer.as_mut_ptr().cast(),
                        size,
                        returned,
                    )
                }
                .map_err(|error| error_kept(&error))
            },
            MAX_LOADED_FILTERS,
            "loaded filters",
        )?;
        let parsed = entries
            .iter()
            .map(|entry| parse_filter_entry(entry))
            .collect::<Result<Vec<Option<LoadedFilter>>, SysmonReadError>>()?;
        Ok(parsed.into_iter().flatten().collect())
    })
}


/// Every instance of the minifilter `filter` per volume, bounded by `deadline`.
pub fn list_filter_instances(filter: &str, deadline: Duration) -> Result<Vec<FilterInstance>, SysmonReadError> {
    check_service_name(filter)?;
    let wide = to_wide_nul(filter);
    bounded(deadline, move || {
        let entries = enumerate(
            |buffer, returned| {
                let mut handle = HANDLE::default();
                let size = buffer_bytes(buffer)?;
                // SAFETY: `wide` is NUL terminated; the buffer is writable for `size` bytes and the out pointers refer to live locals.
                unsafe {
                    FilterInstanceFindFirst(
                        PCWSTR(wide.as_ptr()),
                        InstanceAggregateStandardInformation,
                        buffer.as_mut_ptr().cast(),
                        size,
                        returned,
                        &mut handle,
                    )
                }
                .map(|()| FindGuard {
                    handle,
                    close: close_instance_find,
                })
                .map_err(|error| error_kept(&error))
            },
            |guard, buffer, returned| {
                let size = buffer_bytes(buffer)?;
                // SAFETY: the handle is open (held by the guard) and the buffer is writable for `size` bytes.
                unsafe {
                    FilterInstanceFindNext(
                        guard.handle,
                        InstanceAggregateStandardInformation,
                        buffer.as_mut_ptr().cast(),
                        size,
                        returned,
                    )
                }
                .map_err(|error| error_kept(&error))
            },
            MAX_FILTER_INSTANCES,
            "filter instances",
        )?;
        let parsed = entries
            .iter()
            .map(|entry| parse_instance_entry(entry))
            .collect::<Result<Vec<Option<FilterInstance>>, SysmonReadError>>()?;
        Ok(parsed.into_iter().flatten().collect())
    })
}


enum Kept {
    End,
    Failed(SysmonReadError),
}


fn error_kept(error: &windows::core::Error) -> Kept {
    if is_no_more(error) {
        Kept::End
    } else {
        Kept::Failed(windows_error("filter manager", "filter", error))
    }
}


fn buffer_bytes(buffer: &[u64]) -> Result<u32, Kept> {
    u32::try_from(buffer.len() * WORD_BYTES).map_err(|_| Kept::Failed(SysmonReadError::Malformed { what: "filter buffer" }))
}


fn enumerate(
    first: impl FnOnce(&mut [u64], &mut u32) -> Result<FindGuard, Kept>,
    next: impl FnMut(&FindGuard, &mut [u64], &mut u32) -> Result<(), Kept>,
    max: usize,
    what: &'static str,
) -> Result<Vec<Vec<u8>>, SysmonReadError> {
    let mut buffer = vec![0u64; FILTER_BUFFER_WORDS];
    let mut returned = 0;
    let guard = first(&mut buffer, &mut returned).map(Some).or_else(kept_end)?;
    let entries = match guard {
        None => Vec::new(),
        Some(open) => collect_entries(&open, next, &mut buffer, &mut returned, max)?,
    };
    check_count(entries.len(), max, what)?;
    Ok(entries)
}


fn kept_end<Done>(kept: Kept) -> Result<Option<Done>, SysmonReadError> {
    match kept {
        Kept::End => Ok(None),
        Kept::Failed(error) => Err(error),
    }
}


fn collect_entries(
    guard: &FindGuard,
    mut next: impl FnMut(&FindGuard, &mut [u64], &mut u32) -> Result<(), Kept>,
    buffer: &mut [u64],
    returned: &mut u32,
    max: usize,
) -> Result<Vec<Vec<u8>>, SysmonReadError> {
    let mut entries = vec![entry_bytes(buffer, *returned)?];
    let mut more = true;
    let mut steps = 0;
    while more && steps < MAX_ENUMERATION_STEPS && entries.len() <= max {
        steps += 1;
        let stepped = next(guard, buffer, returned).map(Some).or_else(kept_end)?;
        let item = stepped.map(|()| entry_bytes(buffer, *returned)).transpose()?;
        more = item.is_some();
        entries.extend(item);
    }
    Ok(entries)
}


fn entry_bytes(buffer: &[u64], returned: u32) -> Result<Vec<u8>, SysmonReadError> {
    let bytes = words_to_bytes(buffer);
    let used = to_usize(returned, "entry length")?;
    bytes
        .get(..used)
        .map(<[u8]>::to_vec)
        .ok_or(SysmonReadError::Malformed { what: "entry length" })
}


/// The native machine type of the host (`IsWow64Process2`): it tells an ARM64 host from an AMD64 one under emulation.
pub fn native_machine() -> Result<NativeMachine, SysmonReadError> {
    let mut process = IMAGE_FILE_MACHINE::default();
    let mut native = IMAGE_FILE_MACHINE::default();
    // SAFETY: the pseudo handle of the current process needs no release.
    let current = unsafe { GetCurrentProcess() };
    // SAFETY: both out pointers refer to live locals.
    unsafe { IsWow64Process2(current, &mut process, Some(&mut native)) }
        .map_err(|error| windows_error("IsWow64Process2", "native machine", &error))?;
    Ok(machine_from_code(native.0))
}
