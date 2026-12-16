use crate::types::TestResult;
use std::sync::mpsc::channel;
use std::time::Duration;
use sys_windows::code_dialog::{MAX_TEXT_UNITS, MAX_TITLE_UNITS};
use sys_windows::deadline::spawn_thread;
use sys_windows::notice_plan::*;
use sys_windows::range_workers::{claim_worker, range_workers};
use sys_windows::types::{CodeDialogError, NoticeError};


const MB_OK: u32 = 0;


const MB_INFORMATION: u32 = 0x40;


const MB_FOREGROUND: u32 = 0x1_0000;


const MB_TOPMOST: u32 = 0x4_0000;


const FAKE_CODE: u32 = 5;


const DOCUMENTED_WORKERS: usize = 4;


const DOCUMENTED_DEADLINE_SECONDS: u64 = 10;


const HANG_GUARD: Duration = Duration::from_secs(60);


const SHORT: Duration = Duration::from_millis(50);


const SESSION: u32 = 2;


const TIMEOUT: u32 = 30;


const TITLE: &str = "Remote session";


const TEXT: &str = "Someone requested a remote session for 10 minutes.";


const POLL_ATTEMPTS: usize = 20_000;


const POLL_PAUSE: Duration = Duration::from_millis(1);


fn refusing_spawn(_job: Box<dyn FnOnce() + Send>) -> std::io::Result<()> {
    Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
}


fn call(title: &str, text: &str) -> Result<sys_windows::types::NoticeCall, NoticeError> {
    notice_call(SESSION, title, text, TIMEOUT)
}


#[test]
fn the_call_carries_the_fixed_argument_set_and_never_waits() -> TestResult {
    let built = call(TITLE, TEXT)?;
    assert!(!built.wait);
    assert_eq!(built.style, NOTICE_STYLE);
    assert_eq!(built.session, SESSION);
    assert_eq!(built.timeout_seconds, TIMEOUT);
    assert_eq!(built.title, TITLE.encode_utf16().collect::<Vec<_>>());
    assert_eq!(built.text, TEXT.encode_utf16().collect::<Vec<_>>());
    Ok(())
}


#[test]
fn the_style_is_ok_information_foreground_and_topmost() -> TestResult {
    assert_eq!(NOTICE_STYLE, MB_OK | MB_INFORMATION | MB_FOREGROUND | MB_TOPMOST);
    Ok(())
}


#[test]
fn the_timeout_range_is_one_to_the_maximum() -> TestResult {
    assert!(notice_call(SESSION, TITLE, TEXT, MIN_NOTICE_SECONDS).is_ok());
    assert!(notice_call(SESSION, TITLE, TEXT, MAX_NOTICE_SECONDS).is_ok());
    assert!(matches!(notice_call(SESSION, TITLE, TEXT, 0), Err(NoticeError::BadTimeout { .. })));
    assert!(matches!(
        notice_call(SESSION, TITLE, TEXT, MAX_NOTICE_SECONDS + 1),
        Err(NoticeError::BadTimeout { .. })
    ));
    Ok(())
}


#[test]
fn the_current_session_marker_is_never_a_target() -> TestResult {
    assert!(matches!(notice_call(CURRENT_SESSION, TITLE, TEXT, TIMEOUT), Err(NoticeError::BadSession)));
    assert!(notice_call(0, TITLE, TEXT, TIMEOUT).is_ok());
    Ok(())
}


#[test]
fn an_empty_title_or_text_is_refused() -> TestResult {
    assert!(matches!(call("", TEXT), Err(NoticeError::Empty { what: "title" })));
    assert!(matches!(call(TITLE, ""), Err(NoticeError::Empty { what: "text" })));
    Ok(())
}


#[test]
fn a_nul_or_an_over_long_text_is_refused_by_the_dialog_check() -> TestResult {
    assert!(matches!(
        call("a\0b", TEXT),
        Err(NoticeError::Text(CodeDialogError::EmbeddedNul { what: "title" }))
    ));
    assert!(matches!(
        call(TITLE, &"x".repeat(MAX_TEXT_UNITS + 1)),
        Err(NoticeError::Text(CodeDialogError::TooLong { what: "text", .. }))
    ));
    assert!(matches!(
        call(&"x".repeat(MAX_TITLE_UNITS + 1), TEXT),
        Err(NoticeError::Text(CodeDialogError::TooLong { what: "title", .. }))
    ));
    assert!(call(&"x".repeat(MAX_TITLE_UNITS), &"y".repeat(MAX_TEXT_UNITS)).is_ok());
    Ok(())
}


const CONTROL_AND_FORMAT: &[char] = &[
    '\u{1b}',
    '\n',
    '\r',
    '\t',
    '\u{85}',
    '\u{ad}',
    '\u{600}',
    '\u{61c}',
    '\u{200b}',
    '\u{200e}',
    '\u{200f}',
    '\u{2028}',
    '\u{2029}',
    '\u{202a}',
    '\u{202e}',
    '\u{2060}',
    '\u{2066}',
    '\u{2069}',
    '\u{feff}',
    '\u{fff9}',
    '\u{13430}',
    '\u{1d173}',
    '\u{e0001}',
    '\u{e0041}',
];


#[test]
fn every_control_and_format_character_is_refused_in_the_title_and_in_the_text() -> TestResult {
    CONTROL_AND_FORMAT.iter().for_each(|character| {
        let hostile = format!("name{character}tail");
        assert!(
            matches!(call(&hostile, TEXT), Err(NoticeError::Forbidden { what: "title" })),
            "{character:?}"
        );
        assert!(
            matches!(call(TITLE, &hostile), Err(NoticeError::Forbidden { what: "text" })),
            "{character:?}"
        );
    });
    Ok(())
}


#[test]
fn the_format_table_covers_both_ends_of_every_range_and_nothing_next_to_them() -> TestResult {
    FORMAT_RANGES.iter().for_each(|(first, last)| {
        [*first, *last]
            .iter()
            .for_each(|edge| assert!(call(&edge.to_string(), TEXT).is_err(), "{edge:?}"));
    });
    [
        '\u{ac}',
        '\u{ae}',
        '\u{5ff}',
        '\u{606}',
        '\u{2027}',
        '\u{202f}',
        '\u{205f}',
        '\u{2065}',
        '\u{2070}',
        '\u{fefe}',
        '\u{ff00}',
        '\u{e0000}',
        '\u{e0080}',
    ]
    .iter()
    .for_each(|plain| assert!(call(&plain.to_string(), TEXT).is_ok(), "{plain:?}"));
    Ok(())
}


#[test]
fn ordinary_and_non_ascii_letters_pass() -> TestResult {
    assert!(call("Sitzung f\u{fc}r \u{65e5}\u{672c}", "Anfrage von \u{41f}\u{435}\u{442}\u{440}").is_ok());
    Ok(())
}


fn eventually_free(workers: &sys_windows::types::RangeWorkers) -> bool {
    (0..POLL_ATTEMPTS).any(|_attempt| {
        let available = claim_worker(workers).is_some();
        if !available {
            std::thread::sleep(POLL_PAUSE);
        }
        available
    })
}


#[test]
fn a_finished_notice_returns_its_slot() -> TestResult {
    let workers = range_workers(1);
    run_notice(HANG_GUARD, &workers, spawn_thread, Box::new(|| Ok(())))?;
    assert!(eventually_free(&workers));
    Ok(())
}


#[test]
fn a_failing_notice_gives_its_error() -> TestResult {
    let workers = range_workers(1);
    let result = run_notice(
        HANG_GUARD,
        &workers,
        spawn_thread,
        Box::new(|| {
            Err(NoticeError::Windows {
                operation: "fake",
                code: FAKE_CODE,
            })
        }),
    );
    assert!(matches!(result, Err(NoticeError::Windows { code: FAKE_CODE, .. })));
    Ok(())
}


#[test]
fn a_call_that_hangs_is_a_timeout_and_keeps_its_slot_until_it_ends() -> TestResult {
    let workers = range_workers(1);
    let (release, wait) = channel::<()>();
    let result = run_notice(
        SHORT,
        &workers,
        spawn_thread,
        Box::new(move || wait.recv_timeout(HANG_GUARD).map_err(|_error| NoticeError::WorkerFailed)),
    );
    assert!(matches!(result, Err(NoticeError::Timeout { .. })));
    assert!(claim_worker(&workers).is_none());
    let second = run_notice(HANG_GUARD, &workers, refusing_spawn, Box::new(|| Ok(())));
    assert!(matches!(second, Err(NoticeError::Busy { max: 1 })));
    release.send(())?;
    assert!(eventually_free(&workers));
    Ok(())
}


#[test]
fn a_thread_that_cannot_start_is_a_named_error_and_frees_the_slot() -> TestResult {
    let workers = range_workers(1);
    let result = run_notice(HANG_GUARD, &workers, refusing_spawn, Box::new(|| Ok(())));
    assert!(matches!(result, Err(NoticeError::WorkerFailed)));
    assert!(eventually_free(&workers));
    Ok(())
}


#[test]
fn at_the_cap_no_thread_starts() -> TestResult {
    let workers = range_workers(0);
    let result = run_notice(HANG_GUARD, &workers, spawn_thread, Box::new(|| Ok(())));
    assert!(matches!(result, Err(NoticeError::Busy { max: 0 })));
    Ok(())
}


#[test]
fn the_constants_are_the_documented_values() -> TestResult {
    assert_eq!(NOTICE_DEADLINE, Duration::from_secs(DOCUMENTED_DEADLINE_SECONDS));
    assert_eq!(MAX_NOTICE_WORKERS, DOCUMENTED_WORKERS);
    assert_eq!(CURRENT_SESSION, u32::MAX);
    Ok(())
}
