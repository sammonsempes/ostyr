use crate::types::TestResult;
use sys_windows::host_metrics::{cpu_busy_ratio, drive_root, filetime_ticks, is_fixed_drive, uptime_seconds, CpuTimes, DRIVE_FIXED};


const HIGH_ONE: u32 = 1;


const LOW_MAX: u32 = u32::MAX;


const REMOVABLE: u32 = 2;


const REMOTE: u32 = 4;


const NO_ROOT_DIRECTORY: u32 = 1;


const HALF: f64 = 0.5;


const NONE_BUSY: f64 = 0.0;


const ALL_BUSY: f64 = 1.0;


const FIFTY: u64 = 50;


const HUNDRED: u64 = 100;


const THREE_HUNDRED: u64 = 300;


const FOUR_HUNDRED: u64 = 400;


const FIVE_HUNDRED: u64 = 500;


const MILLIS_BELOW_SECOND: u64 = 999;


const ONE_SECOND: u64 = 1_000;


const NINETY_AND_HALF: u64 = 90_500;


const NINETY: u64 = 90;


fn times(idle: u64, kernel: u64, user: u64) -> CpuTimes {
    CpuTimes { idle, kernel, user }
}


#[test]
fn a_filetime_joins_its_halves() -> TestResult {
    assert_eq!(filetime_ticks(0, 0), 0);
    assert_eq!(filetime_ticks(LOW_MAX, 0), u64::from(LOW_MAX));
    assert_eq!(filetime_ticks(0, HIGH_ONE), 1 << u32::BITS);
    assert_eq!(filetime_ticks(LOW_MAX, LOW_MAX), u64::MAX);
    Ok(())
}


#[test]
fn the_ratio_is_busy_over_total_with_idle_inside_kernel() -> TestResult {
    let ratio = cpu_busy_ratio(&times(0, 0, 0), &times(HUNDRED, HUNDRED + FIFTY, FIFTY)).ok_or("no ratio")?;
    assert!((ratio - HALF).abs() < f64::EPSILON);
    assert_eq!(cpu_busy_ratio(&times(0, 0, 0), &times(HUNDRED, HUNDRED, 0)), Some(NONE_BUSY));
    assert_eq!(cpu_busy_ratio(&times(0, 0, 0), &times(0, HUNDRED, 0)), Some(ALL_BUSY));
    Ok(())
}


#[test]
fn a_backwards_counter_a_still_clock_or_an_impossible_idle_gives_none() -> TestResult {
    let base = times(HUNDRED, THREE_HUNDRED, HUNDRED);
    assert_eq!(cpu_busy_ratio(&base, &base), None);
    assert_eq!(cpu_busy_ratio(&base, &times(HUNDRED - 1, FOUR_HUNDRED, HUNDRED + FIFTY)), None);
    assert_eq!(cpu_busy_ratio(&base, &times(HUNDRED + FIFTY, THREE_HUNDRED - 1, HUNDRED + FIFTY)), None);
    assert_eq!(cpu_busy_ratio(&base, &times(HUNDRED + FIFTY, FOUR_HUNDRED, HUNDRED - 1)), None);
    assert_eq!(cpu_busy_ratio(&base, &times(FIVE_HUNDRED, FOUR_HUNDRED, HUNDRED + FIFTY)), None);
    assert_eq!(cpu_busy_ratio(&times(0, u64::MAX - 1, 0), &times(0, u64::MAX, u64::MAX)), None);
    Ok(())
}


#[test]
fn a_root_is_built_from_a_letter_only() -> TestResult {
    assert_eq!(drive_root('c').as_deref(), Some(r"C:\"));
    assert_eq!(drive_root('Z').as_deref(), Some(r"Z:\"));
    for bad in ['1', ':', '\\', 'é', '\0', ' '] {
        assert_eq!(drive_root(bad), None, "{bad:?}");
    }
    Ok(())
}


#[test]
fn only_a_fixed_disk_is_measured() -> TestResult {
    assert!(is_fixed_drive(DRIVE_FIXED));
    for kind in [0, NO_ROOT_DIRECTORY, REMOVABLE, REMOTE, DRIVE_FIXED + REMOTE] {
        assert!(!is_fixed_drive(kind), "{kind}");
    }
    Ok(())
}


#[test]
fn uptime_is_whole_seconds() -> TestResult {
    assert_eq!(uptime_seconds(MILLIS_BELOW_SECOND), 0);
    assert_eq!(uptime_seconds(ONE_SECOND), 1);
    assert_eq!(uptime_seconds(NINETY_AND_HALF), NINETY);
    Ok(())
}
