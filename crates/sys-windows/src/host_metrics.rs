/// `GetDriveTypeW` answer for a fixed disk.
pub const DRIVE_FIXED: u32 = 3;


/// Bits of a `FILETIME` half.
pub const FILETIME_HALF_BITS: u32 = 32;


/// Milliseconds in a second.
pub const MILLISECONDS_PER_SECOND: u64 = 1_000;


/// System-wide CPU counters in 100 ns ticks; `kernel` includes `idle`, as `GetSystemTimes` reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuTimes {
    pub idle: u64,
    pub kernel: u64,
    pub user: u64,
}


/// The four totals `GlobalMemoryStatusEx` reports, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryStatus {
    pub total_physical: u64,
    pub available_physical: u64,
    pub total_page_file: u64,
    pub available_page_file: u64,
}


/// One volume's size and free space in bytes, the caller's quota applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskSpace {
    pub total_bytes: u64,
    pub free_bytes: u64,
}


/// The 64-bit tick count of a `FILETIME`.
pub fn filetime_ticks(low: u32, high: u32) -> u64 {
    (u64::from(high) << FILETIME_HALF_BITS) | u64::from(low)
}


/// The busy share between two readings, `0.0` to `1.0`; `None` when a counter went backwards or no time passed.
pub fn cpu_busy_ratio(previous: &CpuTimes, current: &CpuTimes) -> Option<f64> {
    let idle = current.idle.checked_sub(previous.idle)?;
    let kernel = current.kernel.checked_sub(previous.kernel)?;
    let user = current.user.checked_sub(previous.user)?;
    let total = kernel.checked_add(user)?;
    let busy = total.checked_sub(idle)?;
    (total > 0).then(|| busy as f64 / total as f64)
}


/// `X:\` for an ASCII letter, upper-cased; anything else is `None`.
pub fn drive_root(letter: char) -> Option<String> {
    letter.is_ascii_alphabetic().then(|| format!("{}:\\", letter.to_ascii_uppercase()))
}


/// Only a fixed disk is ever asked for its space: a network share, a removable or an optical drive can block.
pub fn is_fixed_drive(kind: u32) -> bool {
    kind == DRIVE_FIXED
}


/// Whole seconds of a millisecond tick count.
pub fn uptime_seconds(milliseconds: u64) -> u64 {
    milliseconds / MILLISECONDS_PER_SECOND
}
