#![cfg(windows)]
use crate::consent_plan::{
    check_consent_token, check_wait_millis, helper_arguments, CHILD_PROCESS_RESTRICTED, CONSENT_DESKTOP, CONSENT_KILL_CODE, CONSENT_LABEL,
    CONSENT_TERMINATE_WAIT_MILLIS,
};
use crate::console::{session_environment, wide_null};
use crate::job_command::job_launch;
use crate::session::{
    build_attribute_list, enable_spawn_privileges, list_pointer, no_assignment_fault, raw, system_directory, wait_for_process, windows_directory,
    windows_error, Started,
};
use crate::shell_token::process_token_facts;
use crate::types::{AssignHook, ConsentOutcome, ConsoleError, JobLaunch, WaitFault};
use std::ffi::c_void;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::time::{Duration, Instant};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{HANDLE, WAIT_EVENT, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows::Win32::Security::{
    CreateRestrictedToken, DuplicateTokenEx, SecurityImpersonation, SetTokenInformation, TokenPrimary, TokenSessionId, DISABLE_MAX_PRIVILEGE,
    TOKEN_ACCESS_MASK, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_SESSIONID, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_QUERY,
};
use windows::Win32::System::Threading::{
    CreateProcessAsUserW, GetCurrentProcess, GetExitCodeProcess, OpenProcessToken, ResumeThread, TerminateProcess, WaitForSingleObject,
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT, PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
    STARTF_USESTDHANDLES, STARTUPINFOEXW, STARTUPINFOW,
};


/// The `bInheritHandles` argument of the consent spawn: never, so the helper holds none of the agent's handles.
pub const CONSENT_INHERIT_HANDLES: bool = false;


const STARTUP_INFO_BYTES: u32 = std::mem::size_of::<STARTUPINFOEXW>() as u32;


const SESSION_ID_BYTES: u32 = std::mem::size_of::<u32>() as u32;


fn duplicate_primary(source: &OwnedHandle, access: TOKEN_ACCESS_MASK) -> Result<OwnedHandle, ConsoleError> {
    let mut primary = HANDLE::default();
    // SAFETY: the source token is open for duplication and `primary` is a valid out pointer.
    unsafe {
        DuplicateTokenEx(
            HANDLE(source.as_raw_handle()),
            access,
            None,
            SecurityImpersonation,
            TokenPrimary,
            &mut primary,
        )
    }
    .map_err(|error| windows_error("DuplicateTokenEx", &error))?;
    // SAFETY: the duplicate is new and nothing else owns it.
    Ok(unsafe { OwnedHandle::from_raw_handle(primary.0) })
}


fn restricted_session_token(session_id: u32) -> Result<OwnedHandle, ConsoleError> {
    let mut opened = HANDLE::default();
    // SAFETY: the call returns the pseudo-handle of the current process, which needs no closing.
    let current = unsafe { GetCurrentProcess() };
    // SAFETY: the pseudo-handle is valid and `opened` is a valid out pointer.
    unsafe { OpenProcessToken(current, TOKEN_DUPLICATE | TOKEN_QUERY, &mut opened) }.map_err(|error| windows_error("OpenProcessToken", &error))?;
    // SAFETY: the token handle was just returned and nothing else owns it.
    let agent = unsafe { OwnedHandle::from_raw_handle(opened.0) };
    let duplicate = duplicate_primary(&agent, TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY)?;
    let mut restricted = HANDLE::default();
    // SAFETY: the duplicate is open and `restricted` is a valid out pointer; no SID is disabled, restricted or deleted, every privilege but the change-notify one is removed.
    unsafe {
        CreateRestrictedToken(
            HANDLE(duplicate.as_raw_handle()),
            DISABLE_MAX_PRIVILEGE,
            None,
            None,
            None,
            &mut restricted,
        )
    }
    .map_err(|error| windows_error("CreateRestrictedToken", &error))?;
    // SAFETY: the restricted token is new and nothing else owns it.
    let narrowed = unsafe { OwnedHandle::from_raw_handle(restricted.0) };
    let token = duplicate_primary(
        &narrowed,
        TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_SESSIONID | TOKEN_ADJUST_DEFAULT,
    )?;
    // SAFETY: the token is open with `TOKEN_ADJUST_SESSIONID` and `session_id` is a four-byte value that outlives the call.
    unsafe {
        SetTokenInformation(
            HANDLE(token.as_raw_handle()),
            TokenSessionId,
            std::ptr::from_ref(&session_id).cast::<c_void>(),
            SESSION_ID_BYTES,
        )
    }
    .map_err(|error| windows_error("SetTokenInformation", &error))?;
    Ok(token)
}


fn create_helper(launch: &mut JobLaunch, desktop: &mut [u16], token: &OwnedHandle) -> Result<Started, ConsoleError> {
    let policy = CHILD_PROCESS_RESTRICTED;
    let mut attributes = build_attribute_list(
        PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY as usize,
        std::ptr::from_ref(&policy).cast::<c_void>(),
        std::mem::size_of::<u32>(),
    )?;
    let startup = STARTUPINFOEXW {
        StartupInfo: STARTUPINFOW {
            cb: STARTUP_INFO_BYTES,
            dwFlags: STARTF_USESTDHANDLES,
            lpDesktop: PWSTR(desktop.as_mut_ptr()),
            ..Default::default()
        },
        lpAttributeList: list_pointer(&mut attributes.buffer),
    };
    let mut information = PROCESS_INFORMATION::default();
    // SAFETY: the buffers, the attribute list and `policy` outlive the call, the token is an open primary token, no process attributes, no inherited handle, and `STARTF_USESTDHANDLES` carries null standard handles.
    unsafe {
        CreateProcessAsUserW(
            Some(raw(token)),
            PCWSTR(launch.program.as_ptr()),
            Some(PWSTR(launch.command.as_mut_ptr())),
            None,
            None,
            CONSENT_INHERIT_HANDLES,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            Some(launch.environment.as_ptr().cast::<c_void>()),
            PCWSTR(launch.directory.as_ptr()),
            std::ptr::from_ref(&startup).cast::<STARTUPINFOW>(),
            &mut information,
        )
    }
    .map_err(|error| windows_error("CreateProcessAsUserW", &error))?;
    // SAFETY: the process handle was just returned and nothing else owns it.
    let process = unsafe { OwnedHandle::from_raw_handle(information.hProcess.0) };
    // SAFETY: the thread handle was just returned and nothing else owns it.
    let thread = unsafe { OwnedHandle::from_raw_handle(information.hThread.0) };
    Ok(Started {
        process,
        thread,
        process_id: information.dwProcessId,
    })
}


const RESUME_FAILED: u32 = u32::MAX;


/// Owns the helper's original process handle: dropped before its end was observed, it terminates the helper and waits a bounded time.
struct HelperGuard {
    process: OwnedHandle,
    ended: bool,
}


impl Drop for HelperGuard {
    fn drop(&mut self) {
        if !self.ended {
            if let Err(error) = end_helper(&self.process) {
                tracing::warn!(%error, "ending the consent helper after a failed launch failed");
            }
        }
    }
}


fn exit_code(process: &OwnedHandle) -> Result<u32, ConsoleError> {
    let mut code = 0;
    // SAFETY: the process handle is open and `code` is a valid out pointer.
    unsafe { GetExitCodeProcess(raw(process), &mut code) }.map_err(|error| windows_error("GetExitCodeProcess", &error))?;
    Ok(code)
}


fn end_helper(process: &OwnedHandle) -> Result<(), ConsoleError> {
    let deadline = Instant::now() + Duration::from_millis(CONSENT_TERMINATE_WAIT_MILLIS);
    // SAFETY: the process handle is open for the whole call.
    if let Err(error) = unsafe { TerminateProcess(raw(process), CONSENT_KILL_CODE) } {
        tracing::warn!(code = error.code().0, "terminating the consent helper failed");
    }
    wait_for_process(process, deadline)
}


fn resume(thread: &OwnedHandle) -> Result<(), ConsoleError> {
    // SAFETY: the thread handle is the suspended main thread of the helper.
    let previous = unsafe { ResumeThread(raw(thread)) };
    (previous != RESUME_FAILED)
        .then_some(())
        .ok_or_else(|| windows_error("ResumeThread", &windows::core::Error::from_thread()))
}


fn wait_result(process: &OwnedHandle, wait_millis: u32, fault: WaitFault) -> WAIT_EVENT {
    if fault() {
        WAIT_FAILED
    } else {
        // SAFETY: the process handle is open for the whole call.
        unsafe { WaitForSingleObject(raw(process), wait_millis) }
    }
}


fn wait_for_helper(guard: &mut HelperGuard, wait_millis: u32, fault: WaitFault) -> Result<ConsentOutcome, ConsoleError> {
    let waited = wait_result(&guard.process, wait_millis, fault);
    if waited == WAIT_OBJECT_0 {
        guard.ended = true;
        exit_code(&guard.process).map(ConsentOutcome::Ended)
    } else if waited == WAIT_TIMEOUT {
        guard.ended = true;
        end_helper(&guard.process).map(|()| ConsentOutcome::Deadline)
    } else {
        Err(windows_error("WaitForSingleObject", &windows::core::Error::from_thread()))
    }
}


/// Starts `program consent-prompt <requester> <minutes>` as the agent's restricted SYSTEM token set to `session_id`, on `winsta0\default`, with child processes refused, and waits at most `wait_millis` (1 to 105 000): `Ended(code)` only when the process ended before, `Deadline` after it was terminated with a code other than 10 and 11 (the exit code is never read then); any other path ends the helper, and a failed wait after the terminate (`CloseTimeout`, `WAIT_FAILED`) is an `Err` the caller treats as missing (fail closed).
pub fn launch_consent_helper(
    session_id: u32,
    program: &str,
    requester: &str,
    minutes: u32,
    wait_millis: u32,
) -> Result<ConsentOutcome, ConsoleError> {
    launch_consent_helper_with(session_id, program, requester, minutes, wait_millis, no_assignment_fault, no_wait_fault)
}


/// The no-fault switch of a production wait.
pub fn no_wait_fault() -> bool {
    false
}


/// `launch_consent_helper` with a hook run on the helper's process id before it resumes (an error refuses the launch) and a wait fault switch.
pub fn launch_consent_helper_with(
    session_id: u32,
    program: &str,
    requester: &str,
    minutes: u32,
    wait_millis: u32,
    hook: AssignHook,
    fault: WaitFault,
) -> Result<ConsentOutcome, ConsoleError> {
    let wait = check_wait_millis(wait_millis)?;
    let arguments = helper_arguments(requester, minutes)?;
    let system = system_directory()?;
    let windows = windows_directory()?;
    let [mode, requester_text, minutes_text] = &arguments;
    let planned = job_launch(program, &[mode.as_str(), requester_text.as_str(), minutes_text.as_str()], &[], &system)?;
    let mut launch = JobLaunch {
        environment: session_environment(&system, &windows, CONSENT_LABEL)?,
        ..planned
    };
    let mut desktop = wide_null(CONSENT_DESKTOP);
    enable_spawn_privileges()?;
    let token = restricted_session_token(session_id)?;
    let started = create_helper(&mut launch, &mut desktop, &token)?;
    let mut guard = HelperGuard {
        process: started.process,
        ended: false,
    };
    let facts = process_token_facts(&guard.process).map_err(ConsoleError::from);
    facts
        .and_then(|read| check_consent_token(&read, session_id))
        .and_then(|()| {
            hook(started.process_id).map_err(|code| ConsoleError::Windows {
                operation: "ConsentHook",
                code,
            })
        })
        .and_then(|()| resume(&started.thread))?;
    wait_for_helper(&mut guard, wait, fault)
}
