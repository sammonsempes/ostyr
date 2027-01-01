#![cfg(windows)]
use crate::active_session_judge::{
    guard_of, guarded, is_logon_ui, process_failure, select_active_session, session_count_verdict, token_failure, MAX_NAME_UNITS, WTS_ACTIVE,
};
use crate::native::token_sid;
use crate::process_judge::snapshot_name;
use crate::process_native::process_list;
use crate::types::{ActiveSession, ActiveSessionError, ProcessList, SessionFacts};
use std::collections::BTreeSet;
use std::ffi::c_void;
use windows::core::{Owned, PWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSDomainName, WTSEnumerateSessionsW, WTSFreeMemory, WTSQuerySessionInformationW, WTSQueryUserToken, WTSUserName,
    WTS_INFO_CLASS, WTS_SESSION_INFOW,
};


const ENUMERATION_VERSION: u32 = 1;


const UNIT_BYTES: usize = std::mem::size_of::<u16>();


fn unreadable(operation: &'static str, error: &windows::core::Error) -> ActiveSessionError {
    ActiveSessionError::Unreadable {
        operation,
        code: error.code().0.cast_unsigned(),
    }
}


fn free_memory(pointer: &mut *mut c_void) {
    // SAFETY: the pointer came from a WTS call that hands its buffer to the caller, and the guard releases it exactly once.
    unsafe { WTSFreeMemory(*pointer) };
}


fn session_rows() -> Result<Vec<(u32, u32)>, ActiveSessionError> {
    let mut rows: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
    let mut count = 0;
    // SAFETY: both out pointers are valid for the call; a success hands the caller a buffer released by the guard below.
    unsafe { WTSEnumerateSessionsW(None, 0, ENUMERATION_VERSION, &mut rows, &mut count) }
        .map_err(|error| unreadable("WTSEnumerateSessionsW", &error))?;
    let guard = guard_of(rows.cast::<c_void>(), free_memory);
    let sessions = session_count_verdict(count)?;
    let first = guarded(&guard).cast::<WTS_SESSION_INFOW>().cast_const();
    let rows_present = sessions > 0 && !first.is_null();
    let slice: &[WTS_SESSION_INFOW] = if rows_present {
        // SAFETY: `first` is non-null and the call returned `count` contiguous rows there, valid until the guard releases them; `sessions` equals `count`.
        unsafe { std::slice::from_raw_parts(first, sessions) }
    } else {
        &[]
    };
    Ok(slice.iter().map(|row| (row.SessionId, row.State.0.cast_unsigned())).collect())
}


fn query_name(session_id: u32, class: WTS_INFO_CLASS) -> Result<String, ActiveSessionError> {
    let mut buffer = PWSTR::null();
    let mut bytes = 0;
    // SAFETY: both out pointers are valid for the call; a success hands the caller a buffer released by the guard below.
    unsafe { WTSQuerySessionInformationW(None, session_id, class, &mut buffer, &mut bytes) }
        .map_err(|error| unreadable("WTSQuerySessionInformationW", &error))?;
    let guard = guard_of(buffer.0.cast::<c_void>(), free_memory);
    let units = usize::try_from(bytes).map_or(0, |count| (count / UNIT_BYTES).min(MAX_NAME_UNITS));
    let first = guarded(&guard).cast::<u16>().cast_const();
    Ok((!first.is_null() && units > 0).then_some(units).map_or_else(String::new, |count| {
        // SAFETY: the call returned `bytes` bytes of UTF-16 at `first`, valid until the guard releases them, and `count` is at most half of them.
        snapshot_name(unsafe { std::slice::from_raw_parts(first, count) })
    }))
}


fn user_sid(session_id: u32) -> Result<String, ActiveSessionError> {
    let mut token = HANDLE::default();
    // SAFETY: `token` is a valid out pointer; a success hands its ownership to the guard below; a caller that is not SYSTEM is refused with a code.
    unsafe { WTSQueryUserToken(session_id, &mut token) }.map_err(|error| unreadable("WTSQueryUserToken", &error))?;
    // SAFETY: the token handle was just returned and nothing else owns it.
    let owned = unsafe { Owned::new(token) };
    token_sid(*owned).map_err(|error| token_failure(&error))
}


fn logon_ui_sessions(list: &ProcessList) -> Result<BTreeSet<u32>, ActiveSessionError> {
    list.entries
        .iter()
        .filter(|entry| is_logon_ui(&entry.name))
        .map(|entry| {
            let mut session_id = 0;
            // SAFETY: the out pointer is valid for the call; a process that ended meanwhile is an error code, never a guess.
            unsafe { ProcessIdToSessionId(entry.pid, &mut session_id) }.map(|()| session_id)
        })
        .collect::<Result<BTreeSet<u32>, windows::core::Error>>()
        .map_err(|error| unreadable("ProcessIdToSessionId", &error))
}


fn session_facts(session_id: u32, state: u32, logon_ui: &BTreeSet<u32>) -> Result<SessionFacts, ActiveSessionError> {
    let active = state == WTS_ACTIVE;
    let user = if active { query_name(session_id, WTSUserName)? } else { String::new() };
    let domain = if active { query_name(session_id, WTSDomainName)? } else { String::new() };
    let sid = (active && !user.is_empty()).then(|| user_sid(session_id)).transpose()?;
    Ok(SessionFacts {
        session_id,
        state,
        domain,
        user,
        sid,
        logon_ui: logon_ui.contains(&session_id),
    })
}


/// The one local user at the screen, from `WTSEnumerateSessionsW`, `WTSQuerySessionInformationW`, `WTSQueryUserToken` and the logon screen processes per session; run as SYSTEM.
pub fn active_user_session() -> Result<ActiveSession, ActiveSessionError> {
    let list = process_list().map_err(|error| process_failure(&error))?;
    let logon_ui = logon_ui_sessions(&list)?;
    let facts = session_rows()?
        .into_iter()
        .map(|(session_id, state)| session_facts(session_id, state, &logon_ui))
        .collect::<Result<Vec<SessionFacts>, ActiveSessionError>>()?;
    select_active_session(&facts, list.omitted)
}
