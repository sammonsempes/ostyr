#![cfg(windows)]
use crate::code_dialog::{answer_from_result, build_template, check_code, command_result, DOUBLE_UNITS, EDIT_CAPTURE_UNITS, ID_EDIT, ID_OK};
use crate::service_plan::win32_code;
use crate::types::{Answer, CodeDialogError};
use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::{DialogBoxIndirectParamW, EndDialog, GetDlgItemTextW, DLGTEMPLATE, WM_COMMAND, WM_INITDIALOG};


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


fn end_dialog(window: HWND, result: isize) {
    // SAFETY: `window` is the dialog the procedure was called for, still alive while its own message is handled.
    let ended = unsafe { EndDialog(window, result) };
    if let Err(error) = ended {
        tracing::debug!(code = error.code().0, "ending the code dialog failed");
    }
}


fn command_id(wparam: WPARAM) -> u16 {
    let [low, high, ..] = wparam.0.to_le_bytes();
    u16::from_le_bytes([low, high])
}


extern "system" fn dialog_procedure(window: HWND, message: u32, wparam: WPARAM, _parameter: LPARAM) -> isize {
    match message {
        WM_INITDIALOG => HANDLED,
        WM_COMMAND => {
            let command = command_id(wparam);
            let mut buffer: [u16; EDIT_CAPTURE_UNITS] = [0; EDIT_CAPTURE_UNITS];
            let length = if command == ID_OK { read_edit(window, &mut buffer) } else { 0 };
            let typed = buffer.get(..length).map_or(&[][..], |units| units);
            command_result(command, typed).map_or(NOT_HANDLED, |result| {
                end_dialog(window, result);
                HANDLED
            })
        }
        _ => NOT_HANDLED,
    }
}


/// Shows a topmost modal dialog with `text`, an edit and OK and Cancel; Match only when OK is pressed with exactly `code` typed.
pub fn ask_code(title: &str, text: &str, code: &str) -> Result<Answer, CodeDialogError> {
    let expected = check_code(code)?;
    let words = build_template(title, text)?;
    let aligned = aligned_words(&words);
    // SAFETY: `aligned` is a live DWORD-aligned `DLGTEMPLATE` image for the whole modal call and the procedure is a plain function that keeps no state.
    let result = unsafe { DialogBoxIndirectParamW(None, aligned.as_ptr().cast::<DLGTEMPLATE>(), None, Some(dialog_procedure), LPARAM(0)) };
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
