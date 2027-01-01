#![cfg(windows)]
use crate::host_metrics::{filetime_ticks, CpuTimes, DiskSpace, MemoryStatus};
use std::io;
use windows::core::PCWSTR;
use windows::Win32::Foundation::FILETIME;
use windows::Win32::Storage::FileSystem::{GetDiskFreeSpaceExW, GetDriveTypeW};
use windows::Win32::System::SystemInformation::{GetTickCount64, GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows::Win32::System::Threading::GetSystemTimes;


const EMPTY_TIME: FILETIME = FILETIME {
    dwLowDateTime: 0,
    dwHighDateTime: 0,
};


fn windows_error(error: windows::core::Error) -> io::Error {
    io::Error::from_raw_os_error(error.code().0)
}


/// A root as a NUL-terminated UTF-16 buffer; an embedded NUL is refused.
pub fn wide_root(root: &str) -> io::Result<Vec<u16>> {
    if root.contains('\0') {
        Err(io::Error::from(io::ErrorKind::InvalidInput))
    } else {
        Ok(root.encode_utf16().chain(std::iter::once(0)).collect())
    }
}


/// The system-wide CPU counters.
pub fn system_times() -> io::Result<CpuTimes> {
    let (mut idle, mut kernel, mut user) = (EMPTY_TIME, EMPTY_TIME, EMPTY_TIME);
    // SAFETY: the three pointers are live, writable `FILETIME`s of this frame, used only for the duration of the call.
    unsafe { GetSystemTimes(Some(&raw mut idle), Some(&raw mut kernel), Some(&raw mut user)) }.map_err(windows_error)?;
    Ok(CpuTimes {
        idle: filetime_ticks(idle.dwLowDateTime, idle.dwHighDateTime),
        kernel: filetime_ticks(kernel.dwLowDateTime, kernel.dwHighDateTime),
        user: filetime_ticks(user.dwLowDateTime, user.dwHighDateTime),
    })
}


/// Physical memory and page file totals.
pub fn memory_status() -> io::Result<MemoryStatus> {
    let mut status = MEMORYSTATUSEX {
        dwLength: u32::try_from(size_of::<MEMORYSTATUSEX>()).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?,
        ..MEMORYSTATUSEX::default()
    };
    // SAFETY: `status` is a live `MEMORYSTATUSEX` of this frame whose `dwLength` is set as the call requires.
    unsafe { GlobalMemoryStatusEx(&raw mut status) }.map_err(windows_error)?;
    Ok(MemoryStatus {
        total_physical: status.ullTotalPhys,
        available_physical: status.ullAvailPhys,
        total_page_file: status.ullTotalPageFile,
        available_page_file: status.ullAvailPageFile,
    })
}


/// Size and free bytes of the volume at `root` (`X:\`), the free figure being the caller's own quota.
pub fn disk_space(root: &str) -> io::Result<DiskSpace> {
    let wide = wide_root(root)?;
    let (mut free, mut total) = (0u64, 0u64);
    // SAFETY: `wide` is a NUL-terminated buffer alive for the call; the two outputs are live `u64`s of this frame and the third is omitted.
    unsafe { GetDiskFreeSpaceExW(PCWSTR(wide.as_ptr()), Some(&raw mut free), Some(&raw mut total), None) }.map_err(windows_error)?;
    Ok(DiskSpace {
        total_bytes: total,
        free_bytes: free,
    })
}


/// The `GetDriveTypeW` answer for `root`.
pub fn drive_type(root: &str) -> io::Result<u32> {
    let wide = wide_root(root)?;
    // SAFETY: `wide` is a NUL-terminated buffer alive for the call.
    Ok(unsafe { GetDriveTypeW(PCWSTR(wide.as_ptr())) })
}


/// Milliseconds since boot.
pub fn uptime_milliseconds() -> u64 {
    // SAFETY: the call takes no argument and has no precondition.
    unsafe { GetTickCount64() }
}
