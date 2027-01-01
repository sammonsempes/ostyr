#![cfg(windows)]
use crate::code_dialog::{
    answer_from_result, answer_result, build_template, check_code, check_deadline, command_result, DOUBLE_UNITS, EDIT_CAPTURE_UNITS, ID_EDIT, ID_OK,
    RESULT_TIMEOUT, TIMER_ID,
};
use crate::service_plan::win32_code;
use crate::types::{Answer, CodeDialogError};
use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::{
    DialogBoxIndirectParamW, EndDialog, EndMenu, GetDlgItemTextW, KillTimer, SendMessageW, SetTimer, DLGTEMPLATE, WM_CANCELMODE, WM_COMMAND,
    WM_INITDIALOG, WM_TIMER,
};


const DIALOG_FAILED: isize = -1;


const HANDLED: isize = 1;


const NOT_HANDLED: isize = 0;


fn aligned_words(words: &[u16]) -> Vec<u32> {
    words
        .chunks(DOUBLE_UNITS)
        .map(|pair| match pair {
            [low, high] => u32::from(*low) | (u32::from(*high) << u16::BITS),
            [low] => u32::from(*low),
            _ => 0,
        })
        .collect()
}


fn read_edit(window: HWND, buffer: &mut [u16; EDIT_CAPTURE_UNITS]) -> usize {
    // SAFETY: `window` is the dialog the procedure was called for and `buffer` is a live slice the call fills and terminates inside its length.
    let copied = unsafe { GetDlgItemTextW(window, i32::from(ID_EDIT), buffer.as_mut_slice()) };
    usize::try_from(copied).map_or(0, |length| length.min(EDIT_CAPTURE_UNITS - 1))
}


fn kill_timer(window: HWND) -> bool {
    // SAFETY: `window` is the dialog the procedure was called for; a timer that was never set or already killed only makes the call fail.
    let killed = unsafe { KillTimer(Some(window), TIMER_ID) };
    if let Err(error) = &killed {
        tracing::debug!(code = error.code().0, "killing the code dialog timer failed");
    }
    killed.is_ok()
}


fn end_dialog(window: HWND, result: isize) {
    kill_timer(window);
    // SAFETY: `window` is the dialog the procedure was called for, still alive while its own message is handled.
    let ended = unsafe { EndDialog(window, result) };
    if let Err(error) = ended {
        tracing::debug!(code = error.code().0, "ending the code dialog failed");
    }
}


fn end_answer(window: HWND, result: isize) -> isize {
    if let Some(answer) = answer_result(kill_timer(window), result) {
        end_dialog(window, answer);
        HANDLED
    } else {
        tracing::debug!("an answer after the code dialog timer ended was ignored");
        NOT_HANDLED
    }
}


fn cancel_modes(window: HWND) {
    // SAFETY: `window` is the dialog the procedure was called for; the message carries no pointer and runs on the dialog's own thread.
    let answered = unsafe { SendMessageW(window, WM_CANCELMODE, None, None) };
    tracing::debug!(answered = answered.0, "the code dialog modes were cancelled");
    // SAFETY: the call takes no pointer and only closes the menu the calling (dialog) thread has open, if any.
    if let Err(error) = unsafe { EndMenu() } {
        tracing::debug!(code = error.code().0, "closing the code dialog menu failed");
    }
}


fn start_timer(window: HWND, parameter: LPARAM) {
    let started = u32::try_from(parameter.0).map_or(0, |millis| {
        // SAFETY: `window` is the dialog being initialised; the timer sends `WM_TIMER` to its procedure and needs no callback.
        unsafe { SetTimer(Some(window), TIMER_ID, millis, None) }
    });
    if started == 0 {
        tracing::debug!("the code dialog timer could not be set, ending the dialog unanswered");
        end_dialog(window, RESULT_TIMEOUT);
    }
}


fn command_id(wparam: WPARAM) -> u16 {
    let [low, high, ..] = wparam.0.to_le_bytes();
    u16::from_le_bytes([low, high])
}


/// The dialog procedure; an answer ends the dialog only while its timer is alive, so none can replace a timeout (RD5WDS R1).
extern "system" fn dialog_procedure(window: HWND, message: u32, wparam: WPARAM, parameter: LPARAM) -> isize {
    match message {
        WM_INITDIALOG => {
            start_timer(window, parameter);
            HANDLED
        }
        WM_TIMER if wparam.0 == TIMER_ID => {
            cancel_modes(window);
            end_dialog(window, RESULT_TIMEOUT);
            HANDLED
        }
        WM_COMMAND => {
            let command = command_id(wparam);
            let mut buffer: [u16; EDIT_CAPTURE_UNITS] = [0; EDIT_CAPTURE_UNITS];
            let length = if command == ID_OK { read_edit(window, &mut buffer) } else { 0 };
            let typed = buffer.get(..length).map_or(&[][..], |units| units);
            command_result(command, typed).map_or(NOT_HANDLED, |result| end_answer(window, result))
        }
        _ => NOT_HANDLED,
    }
}


/// Shows a topmost modal dialog with an edit and OK and Cancel: Match only for OK with exactly `code` typed, `Timeout` after `deadline_seconds` (1 to 100).
pub fn ask_code(title: &str, text: &str, code: &str, deadline_seconds: u32) -> Result<Answer, CodeDialogError> {
    let millis = check_deadline(deadline_seconds)?;
    let expected = check_code(code)?;
    let words = build_template(title, text)?;
    let aligned = aligned_words(&words);
    // SAFETY: `aligned` is a live DWORD-aligned `DLGTEMPLATE` image for the whole modal call and the procedure is a plain function that keeps no state.
    let result = unsafe {
        DialogBoxIndirectParamW(
            None,
            aligned.as_ptr().cast::<DLGTEMPLATE>(),
            None,
            Some(dialog_procedure),
            LPARAM(millis as isize),
        )
    };
    if result == DIALOG_FAILED {
        let failure = win32_code(windows::core::Error::from_thread().code().0.cast_unsigned());
        tracing::debug!(failure, "the code dialog could not be shown");
        Err(CodeDialogError::Windows {
            operation: "DialogBoxIndirectParamW",
            code: failure,
        })
    } else {
        Ok(answer_from_result(result, expected))
    }
}
