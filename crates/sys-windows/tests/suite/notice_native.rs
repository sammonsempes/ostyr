use crate::types::TestResult;
use std::time::Duration;
use sys_windows::deadline::spawn_thread;
use sys_windows::notice_native::send_notice;
use sys_windows::notice_plan::{MAX_NOTICE_WORKERS, NOTICE_DEADLINE, NOTICE_STYLE};
use sys_windows::range_workers::range_workers;
use sys_windows::types::NoticeError;
use windows::Win32::UI::WindowsAndMessaging::{MB_ICONINFORMATION, MB_OK, MB_SETFOREGROUND, MB_TOPMOST};


const DOCUMENTED_WORKERS: usize = 4;


const DOCUMENTED_DEADLINE_SECONDS: u64 = 10;


const NO_SUCH_SESSION: u32 = 0x00FF_FF00;


const TIMEOUT: u32 = 5;


const HANG_GUARD: Duration = Duration::from_secs(60);


#[test]
fn the_style_is_the_windows_flags() -> TestResult {
    assert_eq!(NOTICE_STYLE, (MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND | MB_TOPMOST).0);
    Ok(())
}


#[test]
fn a_notice_to_no_session_is_a_windows_error_and_the_pool_is_the_documented_size() -> TestResult {
    let workers = range_workers(MAX_NOTICE_WORKERS);
    assert!(matches!(
        send_notice(&workers, NOTICE_DEADLINE, spawn_thread, NO_SUCH_SESSION, "title", "text", TIMEOUT),
        Err(NoticeError::Windows { .. })
    ));
    assert_eq!(MAX_NOTICE_WORKERS, DOCUMENTED_WORKERS);
    assert_eq!(NOTICE_DEADLINE, Duration::from_secs(DOCUMENTED_DEADLINE_SECONDS));
    Ok(())
}


#[test]
fn a_refused_text_never_reaches_the_call_and_a_busy_pool_is_named() -> TestResult {
    let workers = range_workers(1);
    assert!(matches!(
        send_notice(&workers, HANG_GUARD, spawn_thread, NO_SUCH_SESSION, "t\u{202e}", "text", TIMEOUT),
        Err(NoticeError::Forbidden { .. })
    ));
    let none = range_workers(0);
    assert!(matches!(
        send_notice(&none, HANG_GUARD, spawn_thread, NO_SUCH_SESSION, "title", "text", TIMEOUT),
        Err(NoticeError::Busy { .. })
    ));
    Ok(())
}
