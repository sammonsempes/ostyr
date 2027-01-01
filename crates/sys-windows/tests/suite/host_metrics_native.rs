use crate::types::TestResult;
use sys_windows::host_metrics::{is_fixed_drive, DRIVE_FIXED};
use sys_windows::host_metrics_native::{disk_space, drive_type, memory_status, system_times, uptime_milliseconds, wide_root};


const NOT_A_DRIVE: &str = r"Q:\no-such-drive\";


#[test]
fn the_counters_are_read_and_move_forward() -> TestResult {
    let first = system_times()?;
    let second = system_times()?;
    assert!(first.kernel > 0 && first.idle <= first.kernel);
    assert!(second.kernel >= first.kernel && second.user >= first.user);
    Ok(())
}


#[test]
fn memory_totals_are_consistent() -> TestResult {
    let status = memory_status()?;
    assert!(status.total_physical > 0);
    assert!(status.available_physical <= status.total_physical);
    assert!(status.available_page_file <= status.total_page_file);
    Ok(())
}


#[test]
fn the_system_drive_is_fixed_and_has_space() -> TestResult {
    assert_eq!(drive_type(r"C:\")?, DRIVE_FIXED);
    assert!(is_fixed_drive(drive_type(r"C:\")?));
    let space = disk_space(r"C:\")?;
    assert!(space.total_bytes > 0 && space.free_bytes <= space.total_bytes);
    Ok(())
}


#[test]
fn a_missing_drive_is_an_error_or_not_fixed() -> TestResult {
    assert!(disk_space(NOT_A_DRIVE).is_err());
    assert!(!is_fixed_drive(drive_type(NOT_A_DRIVE)?));
    Ok(())
}


#[test]
fn a_root_with_a_nul_is_refused_before_the_call() -> TestResult {
    assert!(wide_root("C:\\\0").is_err());
    assert!(disk_space("C:\\\0").is_err());
    assert!(drive_type("C:\\\0").is_err());
    assert_eq!(wide_root(r"C:\")?.last(), Some(&0));
    Ok(())
}


#[test]
fn the_uptime_is_positive() -> TestResult {
    assert!(uptime_milliseconds() > 0);
    Ok(())
}
