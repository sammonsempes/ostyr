#![cfg(windows)]
use crate::notice_plan::{notice_call, run_notice};
use crate::types::{NoticeCall, NoticeError, RangeWorkers, SpawnFn};
use std::time::Duration;
use windows::core::PCWSTR;
use windows::Win32::System::RemoteDesktop::WTSSendMessageW;
use windows::Win32::UI::WindowsAndMessaging::{MESSAGEBOX_RESULT, MESSAGEBOX_STYLE};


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


/// Shows a topmost message box in `session` without waiting (`bWait` FALSE) through the caller's pool; the text is checked here whatever the caller did.
pub fn send_notice(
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
