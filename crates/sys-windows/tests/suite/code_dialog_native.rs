use crate::types::TestResult;
use std::sync::mpsc::{channel, Receiver};
use std::time::Duration;
use sys_windows::code_dialog_native::ask_code;
use sys_windows::types::{Answer, CodeDialogError};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::{
    FindWindowW, GetDlgItem, GetForegroundWindow, GetGUIThreadInfo, GetWindowThreadProcessId, IsWindow, PostMessageW, SetDlgItemTextW, GUITHREADINFO,
    GUITHREADINFO_FLAGS, GUI_INMENUMODE, GUI_INMOVESIZE, WM_CLOSE, WM_COMMAND, WM_CONTEXTMENU, WM_SYSCOMMAND, WM_TIMER,
};


const CODE: &str = "123456";


const OK_COMMAND: usize = 1;


const OK_ID: i32 = 1;


const CANCEL_COMMAND: usize = 2;


const EDIT_ID: i32 = 101;


const FIND_ATTEMPTS: u32 = 200;


const POLL_MILLIS: u64 = 50;


const ANSWER_SECONDS: u64 = 60;


const LONG_DEADLINE_SECONDS: u32 = 100;


const SHORT_DEADLINE_SECONDS: u32 = 2;


const OTHER_TIMER_ID: usize = 4242;


const OTHER_TIMER_WAIT_MILLIS: u64 = 500;


const OVERLONG_UNITS: usize = 200;


fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}


fn show(title: &str, seconds: u32) -> Receiver<Result<Answer, CodeDialogError>> {
    let (sender, receiver) = channel();
    let owned = title.to_string();
    std::thread::spawn(move || {
        let answer = ask_code(&owned, "Type the code 123456 to accept", CODE, seconds);
        sender.send(answer).is_err().then(|| tracing::debug!("the test stopped listening"));
    });
    receiver
}


fn controls_exist(window: HWND) -> bool {
    // SAFETY: `window` was just returned by `FindWindowW`; a window that is gone makes the call fail, never read memory.
    let edit = unsafe { GetDlgItem(Some(window), EDIT_ID) };
    // SAFETY: as above.
    let button = unsafe { GetDlgItem(Some(window), OK_ID) };
    edit.is_ok() && button.is_ok()
}


fn find(title: &str, receiver: &Receiver<Result<Answer, CodeDialogError>>) -> Result<HWND, Box<dyn std::error::Error>> {
    let name = wide(title);
    (0..FIND_ATTEMPTS)
        .find_map(|_| {
            std::thread::sleep(Duration::from_millis(POLL_MILLIS));
            // SAFETY: `name` is a live NUL-terminated UTF-16 string for the call.
            unsafe { FindWindowW(PCWSTR::null(), PCWSTR(name.as_ptr())) }
                .ok()
                .filter(|window| controls_exist(*window))
        })
        .ok_or_else(|| format!("the dialog never appeared: {:?}", receiver.try_recv()).into())
}


fn type_text(window: HWND, text: &str) -> TestResult {
    let value = wide(text);
    // SAFETY: `window` is the dialog found by title and `value` is a live NUL-terminated UTF-16 string for the call.
    unsafe { SetDlgItemTextW(window, EDIT_ID, PCWSTR(value.as_ptr())) }.map_err(|error| error.message())?;
    Ok(())
}


fn command(window: HWND, id: usize) -> TestResult {
    // SAFETY: `window` is the dialog found by title; the message carries no pointer.
    unsafe { PostMessageW(Some(window), WM_COMMAND, WPARAM(id), LPARAM(0)) }.map_err(|error| error.message())?;
    Ok(())
}


fn answer(receiver: &Receiver<Result<Answer, CodeDialogError>>) -> Result<Answer, Box<dyn std::error::Error>> {
    Ok(receiver.recv_timeout(Duration::from_secs(ANSWER_SECONDS))??)
}


fn run(title: &str, typed: Option<&str>, id: usize) -> Result<Answer, Box<dyn std::error::Error>> {
    let unique = format!("{title} {}", std::process::id());
    let receiver = show(&unique, LONG_DEADLINE_SECONDS);
    let window = find(&unique, &receiver)?;
    typed.map_or(Ok(()), |text| type_text(window, text))?;
    command(window, id)?;
    answer(&receiver)
}


#[test]
fn the_code_and_ok_match() -> TestResult {
    assert_eq!(run("code-match", Some(CODE), OK_COMMAND)?, Answer::Match);
    Ok(())
}


#[test]
fn ok_alone_is_a_mismatch() -> TestResult {
    assert_eq!(run("code-ok-alone", None, OK_COMMAND)?, Answer::Mismatch);
    Ok(())
}


#[test]
fn a_wrong_code_a_prefix_and_a_longer_text_are_mismatches() -> TestResult {
    assert_eq!(run("code-wrong", Some("123457"), OK_COMMAND)?, Answer::Mismatch);
    assert_eq!(run("code-prefix", Some("12345"), OK_COMMAND)?, Answer::Mismatch);
    assert_eq!(run("code-longer", Some("1234567"), OK_COMMAND)?, Answer::Mismatch);
    let overlong = format!("{CODE}{}", "0".repeat(OVERLONG_UNITS));
    assert_eq!(run("code-overlong", Some(&overlong), OK_COMMAND)?, Answer::Mismatch);
    Ok(())
}


#[test]
fn cancel_gives_cancel_even_with_the_code_typed() -> TestResult {
    assert_eq!(run("code-cancel", Some(CODE), CANCEL_COMMAND)?, Answer::Cancel);
    Ok(())
}


#[test]
fn closing_the_window_is_a_cancel() -> TestResult {
    let unique = format!("code-close {}", std::process::id());
    let receiver = show(&unique, LONG_DEADLINE_SECONDS);
    let window = find(&unique, &receiver)?;
    // SAFETY: `window` is the dialog found by title; the message carries no pointer.
    unsafe { PostMessageW(Some(window), WM_CLOSE, WPARAM(0), LPARAM(0)) }.map_err(|error| error.message())?;
    assert_eq!(answer(&receiver)?, Answer::Cancel);
    Ok(())
}


#[test]
fn a_bad_code_and_a_bad_text_are_refused_before_any_window() -> TestResult {
    assert!(matches!(ask_code("t", "x", "12345", 1), Err(CodeDialogError::BadCode)));
    assert!(matches!(ask_code("t", "x\0y", CODE, 1), Err(CodeDialogError::EmbeddedNul { .. })));
    Ok(())
}


#[test]
fn a_dialog_nobody_answers_ends_by_itself_unanswered() -> TestResult {
    let unique = format!("code-deadline {}", std::process::id());
    let receiver = show(&unique, SHORT_DEADLINE_SECONDS);
    let window = find(&unique, &receiver)?;
    assert_eq!(answer(&receiver)?, Answer::Timeout);
    // SAFETY: `IsWindow` only reads the handle value and answers false for a destroyed window.
    assert!(!unsafe { IsWindow(Some(window)) }.as_bool());
    Ok(())
}


#[test]
fn the_right_code_typed_but_never_confirmed_is_never_read_after_the_deadline() -> TestResult {
    let unique = format!("code-typed-timeout {}", std::process::id());
    let receiver = show(&unique, SHORT_DEADLINE_SECONDS);
    let window = find(&unique, &receiver)?;
    type_text(window, CODE)?;
    assert_eq!(answer(&receiver)?, Answer::Timeout);
    Ok(())
}


#[test]
fn a_timer_message_with_another_id_does_not_end_the_dialog() -> TestResult {
    let unique = format!("code-other-timer {}", std::process::id());
    let receiver = show(&unique, LONG_DEADLINE_SECONDS);
    let window = find(&unique, &receiver)?;
    // SAFETY: `window` is the dialog found by title; the message carries no pointer.
    unsafe { PostMessageW(Some(window), WM_TIMER, WPARAM(OTHER_TIMER_ID), LPARAM(0)) }.map_err(|error| error.message())?;
    assert!(receiver.recv_timeout(Duration::from_millis(OTHER_TIMER_WAIT_MILLIS)).is_err());
    command(window, CANCEL_COMMAND)?;
    assert_eq!(answer(&receiver)?, Answer::Cancel);
    Ok(())
}


#[test]
fn a_deadline_of_zero_or_above_the_limit_is_refused_before_any_window() -> TestResult {
    assert!(matches!(ask_code("t", "x", CODE, 0), Err(CodeDialogError::BadDeadline { .. })));
    assert!(matches!(
        ask_code("t", "x", CODE, LONG_DEADLINE_SECONDS + 1),
        Err(CodeDialogError::BadDeadline { .. })
    ));
    Ok(())
}


const MENU_DEADLINE_SECONDS: u32 = 4;


const NO_POSITION: isize = -1;


fn in_mode(window: HWND, flag: GUITHREADINFO_FLAGS) -> bool {
    // SAFETY: `window` is the dialog found by title; the call only reads the window's thread id.
    let thread = unsafe { GetWindowThreadProcessId(window, None) };
    let mut info = GUITHREADINFO {
        cbSize: std::mem::size_of::<GUITHREADINFO>() as u32,
        ..GUITHREADINFO::default()
    };
    // SAFETY: `info` is a live structure with its size set, filled by the call.
    unsafe { GetGUIThreadInfo(thread, &mut info) }.is_ok() && info.flags.contains(flag)
}


fn open_edit_menu(window: HWND) -> TestResult {
    // SAFETY: `window` is the dialog found by title and the edit is its child.
    let edit = unsafe { GetDlgItem(Some(window), EDIT_ID) }.map_err(|error| error.message())?;
    // SAFETY: the message carries no pointer (position -1 is the keyboard form, as Shift+F10).
    unsafe { PostMessageW(Some(edit), WM_CONTEXTMENU, WPARAM(edit.0 as usize), LPARAM(NO_POSITION)) }.map_err(|error| error.message())?;
    (0..FIND_ATTEMPTS)
        .find_map(|_| {
            std::thread::sleep(Duration::from_millis(POLL_MILLIS));
            in_mode(window, GUI_INMENUMODE).then_some(())
        })
        .ok_or_else(|| "the edit context menu never opened".into())
}


fn gone(title: &str, window: HWND) -> bool {
    let name = wide(title);
    // SAFETY: `name` is a live NUL-terminated UTF-16 string for the call.
    let found = unsafe { FindWindowW(PCWSTR::null(), PCWSTR(name.as_ptr())) }.is_ok();
    // SAFETY: `IsWindow` only reads the handle value.
    !found && !unsafe { IsWindow(Some(window)) }.as_bool()
}


#[test]
fn a_context_menu_open_at_the_deadline_does_not_keep_the_dialog_alive() -> TestResult {
    let unique = format!("code-menu-deadline {}", std::process::id());
    let receiver = show(&unique, MENU_DEADLINE_SECONDS);
    let window = find(&unique, &receiver)?;
    open_edit_menu(window)?;
    assert_eq!(answer(&receiver)?, Answer::Timeout);
    assert!(gone(&unique, window));
    Ok(())
}


#[test]
fn the_right_code_with_a_menu_open_at_the_deadline_is_a_timeout() -> TestResult {
    let unique = format!("code-menu-typed {}", std::process::id());
    let receiver = show(&unique, MENU_DEADLINE_SECONDS);
    let window = find(&unique, &receiver)?;
    type_text(window, CODE)?;
    open_edit_menu(window)?;
    assert_eq!(answer(&receiver)?, Answer::Timeout);
    assert!(gone(&unique, window));
    Ok(())
}


const SC_MOVE_KEYBOARD: usize = 0xF010;


const MOVE_DEADLINE_SECONDS: u32 = 10;


const MOVE_ATTEMPTS: u32 = 100;


fn foreground_report(window: HWND) -> String {
    // SAFETY: the call takes no argument and only reads the foreground window handle.
    let foreground = unsafe { GetForegroundWindow() };
    let mut info = GUITHREADINFO {
        cbSize: std::mem::size_of::<GUITHREADINFO>() as u32,
        ..GUITHREADINFO::default()
    };
    // SAFETY: `window` is the dialog found by title; the call only reads the window's thread id.
    let thread = unsafe { GetWindowThreadProcessId(window, None) };
    // SAFETY: `info` is a live structure with its size set, filled by the call.
    let read = unsafe { GetGUIThreadInfo(thread, &mut info) }.is_ok();
    format!(
        "dialog is foreground: {}, a foreground window exists: {}, thread info read: {read}, thread active window is the dialog: {}",
        foreground == window,
        !foreground.0.is_null(),
        info.hwndActive == window
    )
}


fn start_move_loop(window: HWND) -> TestResult {
    (0..MOVE_ATTEMPTS)
        .find_map(|_| {
            // SAFETY: `window` is the dialog found by title; the message carries no pointer.
            let posted = unsafe { PostMessageW(Some(window), WM_SYSCOMMAND, WPARAM(SC_MOVE_KEYBOARD), LPARAM(0)) };
            std::thread::sleep(Duration::from_millis(POLL_MILLIS));
            (posted.is_ok() && in_mode(window, GUI_INMOVESIZE)).then_some(())
        })
        .ok_or_else(|| format!("the move loop never started: {}", foreground_report(window)).into())
}


#[test]
fn a_keyboard_move_loop_open_at_the_deadline_does_not_keep_the_dialog_alive() -> TestResult {
    let unique = format!("code-move-deadline {}", std::process::id());
    let receiver = show(&unique, MOVE_DEADLINE_SECONDS);
    let window = find(&unique, &receiver)?;
    start_move_loop(window)?;
    assert_eq!(answer(&receiver)?, Answer::Timeout);
    assert!(gone(&unique, window));
    Ok(())
}
