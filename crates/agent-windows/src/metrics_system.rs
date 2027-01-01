//! The production readers: the documented Windows calls through `sys-windows`; other platforms have none, so no metrics step runs there.

use crate::metrics::MetricsHooks;


/// No readers: the rounds of a test that does not sample the host.
pub fn no_metrics() -> Option<MetricsHooks> {
    None
}


#[cfg(windows)]
pub fn production_metrics() -> Option<MetricsHooks> {
    use crate::metrics::computer_name;
    use sys_windows::host_metrics_native::{disk_space, drive_type, memory_status, system_times, uptime_milliseconds};
    Some(MetricsHooks {
        cpu: system_times,
        memory: memory_status,
        uptime_milliseconds,
        drive_type,
        disk_space,
        computer_name,
    })
}


#[cfg(not(windows))]
pub fn production_metrics() -> Option<MetricsHooks> {
    None
}
