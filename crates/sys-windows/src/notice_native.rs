#![cfg(windows)]
use crate::deadline::spawn_thread;
use crate::notice_plan::{notice_call, run_notice, MAX_NOTICE_WORKERS, NOTICE_DEADLINE};
use crate::range_workers::range_workers;
use crate::types::{NoticeCall, NoticeError, RangeWorkers, SpawnFn};
use std::sync::LazyLock;
use std::time::Duration;
use windows::core::PCWSTR;
use windows::Win32::System::RemoteDesktop::WTSSendMessageW;
use windows::Win32::UI::WindowsAndMessaging::{MESSAGEBOX_RESULT, MESSAGEBOX_STYLE};


static NOTICE_WORKERS: LazyLock<RangeWorkers> = LazyLock::new(|| range_workers(MAX_NOTICE_WORKERS));


fn terminated(units: &[u16]) -> Vec<u16> {
    units.iter().copied().chain(std::iter::once(0)).collect()
}


fn byte_length(units: &[u16]) -> u32 {
    u32::try_from(units.len().saturating_mul(std::mem::size_of::<u16>())).unwrap_or(u32::MAX)
}


fn deliver(call: &NoticeCall) -> Result<(), NoticeError> {
    let title = terminated(&call.title);
    let text = terminated(&call.text);
    let mut response = MESSAGEBOX_RESULT(0);
    // SAFETY: both strings are NUL-terminated and live for the call, the lengths are their byte sizes, and `response` is a valid out pointer.
    unsafe {
        WTSSendMessageW(
            None,
            call.session,
            PCWSTR(title.as_ptr()),
            byte_length(&call.title),
            PCWSTR(text.as_ptr()),
            byte_length(&call.text),
            MESSAGEBOX_STYLE(call.style),
            call.timeout_seconds,
            &mut response,
            call.wait,
        )
    }
    .map_err(|error| NoticeError::Windows {
        operation: "WTSSendMessageW",
        code: error.code().0.cast_unsigned(),
    })
}


/// `send_notice` with its own worker pool, deadline and thread spawner (tests).
pub fn send_notice_with(
    workers: &RangeWorkers,
    deadline: Duration,
    spawn: SpawnFn,
    session: u32,
    title: &str,
    text: &str,
    timeout_seconds: u32,
) -> Result<(), NoticeError> {
    let call = notice_call(session, title, text, timeout_seconds)?;
    run_notice(deadline, workers, spawn, Box::new(move || deliver(&call)))
}


/// Shows a topmost message box in `session` without waiting (`bWait` FALSE); the text is checked here whatever the caller did.
pub fn send_notice(session: u32, title: &str, text: &str, timeout_seconds: u32) -> Result<(), NoticeError> {
    send_notice_with(&NOTICE_WORKERS, NOTICE_DEADLINE, spawn_thread, session, title, text, timeout_seconds)
}
