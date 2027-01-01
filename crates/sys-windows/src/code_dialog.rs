use crate::consent_plan::CONSENT_WAIT_SECONDS;
use crate::types::{Answer, CodeDialogError};


pub const CODE_DIGITS: usize = 6;


pub const MAX_TITLE_UNITS: usize = 128;


pub const MAX_TEXT_UNITS: usize = 1_024;


pub const EDIT_CAPTURE_UNITS: usize = 65;


pub const ID_OK: u16 = 1;


pub const ID_CANCEL: u16 = 2;


pub const ID_TEXT: u16 = 100;


pub const ID_EDIT: u16 = 101;


pub const RESULT_CANCEL: isize = 2;


pub const RESULT_MISMATCH: isize = 1;


pub const RESULT_TIMEOUT: isize = 3;


pub const MILLIS_PER_SECOND: u32 = 1_000;


pub const TIMER_ID: usize = 1;


pub const RESULT_DIGITS_BASE: isize = 10;


pub const DIGIT_BASE: isize = 10;


pub const DOUBLE_UNITS: usize = 2;


pub const CODE_LIMIT: isize = 1_000_000;


pub const WS_POPUP: u32 = 0x8000_0000;


pub const WS_CAPTION: u32 = 0x00C0_0000;


pub const WS_SYSMENU: u32 = 0x0008_0000;


pub const WS_VISIBLE: u32 = 0x1000_0000;


pub const WS_CHILD: u32 = 0x4000_0000;


pub const WS_BORDER: u32 = 0x0080_0000;


pub const WS_TABSTOP: u32 = 0x0001_0000;


pub const DS_MODALFRAME: u32 = 0x80;


pub const DS_SETFOREGROUND: u32 = 0x200;


pub const DS_CENTER: u32 = 0x800;


pub const SS_NOPREFIX: u32 = 0x80;


pub const ES_AUTOHSCROLL: u32 = 0x80;


pub const BS_DEFPUSHBUTTON: u32 = 1;


pub const WS_EX_TOPMOST: u32 = 0x8;


pub const DIALOG_STYLE: u32 = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE | DS_MODALFRAME | DS_SETFOREGROUND | DS_CENTER;


pub const DIALOG_EXTENDED_STYLE: u32 = WS_EX_TOPMOST;


pub const TEXT_STYLE: u32 = WS_CHILD | WS_VISIBLE | SS_NOPREFIX;


pub const EDIT_STYLE: u32 = WS_CHILD | WS_VISIBLE | WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL;


pub const OK_STYLE: u32 = WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON;


pub const CANCEL_STYLE: u32 = WS_CHILD | WS_VISIBLE | WS_TABSTOP;


pub const CLASS_ATOM_MARKER: u16 = 0xFFFF;


pub const CLASS_BUTTON: u16 = 0x0080;


pub const CLASS_EDIT: u16 = 0x0081;


pub const CLASS_STATIC: u16 = 0x0082;


pub const RECT_LEN: usize = 4;


pub const ITEM_COUNT: u16 = 4;


pub const DIALOG_RECT: [i16; RECT_LEN] = [0, 0, 260, 130];


pub const TEXT_RECT: [i16; RECT_LEN] = [10, 8, 240, 78];


pub const EDIT_RECT: [i16; RECT_LEN] = [10, 92, 80, 14];


pub const OK_RECT: [i16; RECT_LEN] = [110, 92, 60, 16];


pub const CANCEL_RECT: [i16; RECT_LEN] = [180, 92, 60, 16];


pub const OK_LABEL: &str = "OK";


pub const CANCEL_LABEL: &str = "Cancel";


/// The number of the code the user must type: exactly `CODE_DIGITS` ASCII digits.
pub fn check_code(code: &str) -> Result<isize, CodeDialogError> {
    let digits = code.len() == CODE_DIGITS && code.bytes().all(|byte| byte.is_ascii_digit());
    if digits {
        Ok(code.bytes().fold(0, |value, byte| value * DIGIT_BASE + isize::from(byte - b'0')))
    } else {
        Err(CodeDialogError::BadCode)
    }
}


/// The dialog deadline in milliseconds: 1 to `CONSENT_WAIT_SECONDS` seconds, else a named error before any window.
pub fn check_deadline(seconds: u32) -> Result<u32, CodeDialogError> {
    (1..=CONSENT_WAIT_SECONDS)
        .contains(&seconds)
        .then(|| seconds * MILLIS_PER_SECOND)
        .ok_or(CodeDialogError::BadDeadline {
            max_seconds: CONSENT_WAIT_SECONDS,
        })
}


/// One text of the dialog as UTF-16 without a terminator: no NUL inside and at most `max` units.
pub fn check_text(what: &'static str, text: &str, max: usize) -> Result<Vec<u16>, CodeDialogError> {
    let units: Vec<u16> = text.encode_utf16().collect();
    if text.contains('\0') {
        Err(CodeDialogError::EmbeddedNul { what })
    } else if units.len() > max {
        Err(CodeDialogError::TooLong { what, max })
    } else {
        Ok(units)
    }
}


/// The dialog result for what the edit holds: the code's number when it is exactly `CODE_DIGITS` ASCII digits, else the mismatch value.
pub fn typed_result(typed: &[u16]) -> isize {
    let digits: Option<Vec<isize>> = typed
        .iter()
        .map(|unit| u8::try_from(*unit).ok().filter(u8::is_ascii_digit).map(|byte| isize::from(byte - b'0')))
        .collect();
    match digits {
        Some(values) if values.len() == CODE_DIGITS => RESULT_DIGITS_BASE + values.iter().fold(0, |number, digit| number * DIGIT_BASE + digit),
        Some(_) | None => RESULT_MISMATCH,
    }
}


/// The result a command ends the dialog with: OK reads the edit, Cancel cancels, any other command keeps the dialog open.
pub fn command_result(command: u16, typed: &[u16]) -> Option<isize> {
    match command {
        ID_OK => Some(typed_result(typed)),
        ID_CANCEL => Some(RESULT_CANCEL),
        _ => None,
    }
}


/// An answer counts only while the dialog timer is alive: after the timer arm ran, none can replace the timeout (RD5WDS R1).
pub fn answer_result(timer_alive: bool, result: isize) -> Option<isize> {
    timer_alive.then_some(result)
}


/// The answer for what `DialogBoxIndirectParamW` returned and the number of the expected code.
pub fn answer_from_result(result: isize, expected: isize) -> Answer {
    let typed = result.saturating_sub(RESULT_DIGITS_BASE);
    let in_range = (0..CODE_LIMIT).contains(&typed);
    match result {
        RESULT_CANCEL => Answer::Cancel,
        RESULT_MISMATCH => Answer::Mismatch,
        RESULT_TIMEOUT => Answer::Timeout,
        _ if in_range && typed == expected => Answer::Match,
        _ if in_range => Answer::Mismatch,
        _ => Answer::Other,
    }
}


fn push_double(words: &mut Vec<u16>, value: u32) {
    let [first, second, third, fourth] = value.to_le_bytes();
    words.push(u16::from_le_bytes([first, second]));
    words.push(u16::from_le_bytes([third, fourth]));
}


fn pad_to_double(words: &mut Vec<u16>) {
    if !words.len().is_multiple_of(DOUBLE_UNITS) {
        words.push(0);
    }
}


fn push_item(words: &mut Vec<u16>, style: u32, rect: [i16; RECT_LEN], id: u16, class: u16, title: &[u16]) {
    pad_to_double(words);
    push_double(words, style);
    push_double(words, 0);
    words.extend(rect.iter().map(|value| value.cast_unsigned()));
    words.push(id);
    words.push(CLASS_ATOM_MARKER);
    words.push(class);
    words.extend_from_slice(title);
    words.push(0);
    words.push(0);
}


/// The `DLGTEMPLATE` words: the dialog, one static text, one edit, OK and Cancel; every item starts on a DWORD boundary.
pub fn build_template(title: &str, text: &str) -> Result<Vec<u16>, CodeDialogError> {
    let title_units = check_text("title", title, MAX_TITLE_UNITS)?;
    let text_units = check_text("text", text, MAX_TEXT_UNITS)?;
    let ok_units: Vec<u16> = OK_LABEL.encode_utf16().collect();
    let cancel_units: Vec<u16> = CANCEL_LABEL.encode_utf16().collect();
    let mut words: Vec<u16> = Vec::new();
    push_double(&mut words, DIALOG_STYLE);
    push_double(&mut words, DIALOG_EXTENDED_STYLE);
    words.push(ITEM_COUNT);
    words.extend(DIALOG_RECT.iter().map(|value| value.cast_unsigned()));
    words.push(0);
    words.push(0);
    words.extend_from_slice(&title_units);
    words.push(0);
    push_item(&mut words, TEXT_STYLE, TEXT_RECT, ID_TEXT, CLASS_STATIC, &text_units);
    push_item(&mut words, EDIT_STYLE, EDIT_RECT, ID_EDIT, CLASS_EDIT, &[]);
    push_item(&mut words, OK_STYLE, OK_RECT, ID_OK, CLASS_BUTTON, &ok_units);
    push_item(&mut words, CANCEL_STYLE, CANCEL_RECT, ID_CANCEL, CLASS_BUTTON, &cancel_units);
    Ok(words)
}
