#[path = "common/types.rs"]
mod types;


use agent_channel::blocking::spawn_named;
use agent_channel::error::BlockingError;
use agent_windows::desktop_consent::{
    answer_of, ask_consent, draw_code, helper_exit, minutes_of, parse_minutes, prompt_text, requester_text, run_helper, same_user, start_consent,
    take_prompt, wait_millis, ConsentRequest, PromptAnswer, CONSENT_GRACE_SECONDS, EXIT_GRANTED, EXIT_OTHER, EXIT_REFUSED, MAX_CODE_DRAWS,
    MAX_MINUTES, MAX_REQUESTER_CHARS, PROMPT_TITLE,
};
use agent_windows::error::SessionError;
use agent_windows::serve::{exit_number, parse_mode, Mode, ServeError, CONSENT_WORD, RESERVED_WORDS};
use agent_windows::types::CodeDrawError;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use sys_windows::consent_plan::{CONSENT_WAIT_SECONDS, MAX_CONSENT_WAIT_MILLIS};
use sys_windows::types::{ActiveSession, ActiveSessionError, Answer, CodeDialogError, ConsentOutcome, ConsoleError};
use types::TestResult;


const SESSION_ID: u32 = 2;


const OTHER_SESSION_ID: u32 = 3;


const SID: &str = "S-1-5-21-1-2-3-1001";


const OTHER_SID: &str = "S-1-5-21-1-2-3-1002";


const MAX_SECONDS: u64 = 4_000;


const EXPECTED_MINUTES: u32 = 67;


const PROGRAM: &str = "C:\\program.exe";


const HUGE_REQUESTER_CHARS: usize = 10_000;


const MAX_TEXT_UNITS: usize = 1_024;


const POLL_MILLIS: u64 = 20;


const POLL_ATTEMPTS: u32 = 1_000;


const CODE_ONE: u32 = 123_456;


const SECONDS_PER_MINUTE: u64 = 60;


const TWO_MINUTES: u32 = 2;


const FIVE_MINUTES: u32 = 5;


const PINNED_WAIT_SECONDS: u32 = 100;


const PINNED_GRACE_SECONDS: u32 = 5;


const PINNED_WAIT_MILLIS: u32 = 105_000;


const CODE_GRANTED: u8 = 10;


const CODE_REFUSED: u8 = 11;


const CODE_OTHER: u8 = 12;


const STILL_ACTIVE_CODE: u32 = 259;


const ENDED_OTHER_CODES: [u32; 8] = [0, 1, 9, 12, 13, 101, STILL_ACTIVE_CODE, 0xC000_0005];


fn good() -> Result<ActiveSession, ActiveSessionError> {
    Ok(ActiveSession {
        session_id: SESSION_ID,
        sid: SID.to_string(),
        account: "LAB\\user".to_string(),
    })
}


fn other_session() -> Result<ActiveSession, ActiveSessionError> {
    Ok(ActiveSession {
        session_id: OTHER_SESSION_ID,
        sid: SID.to_string(),
        account: "LAB\\user".to_string(),
    })
}


fn other_sid() -> Result<ActiveSession, ActiveSessionError> {
    Ok(ActiveSession {
        session_id: SESSION_ID,
        sid: OTHER_SID.to_string(),
        account: "LAB\\user".to_string(),
    })
}


fn nobody() -> Result<ActiveSession, ActiveSessionError> {
    Err(ActiveSessionError::NoSession)
}


fn unreadable() -> Result<ActiveSession, ActiveSessionError> {
    Err(ActiveSessionError::ProcessListTruncated)
}


fn ended(code: u32) -> Result<ConsentOutcome, ConsoleError> {
    Ok(ConsentOutcome::Ended(code))
}


fn launch(session: u32, program: &str, requester: &str, minutes: u32, wait: u32) -> Result<ConsentOutcome, ConsoleError> {
    let thread = std::thread::current();
    let steered = (session, minutes, wait) == (SESSION_ID, EXPECTED_MINUTES, MAX_CONSENT_WAIT_MILLIS) && program == PROGRAM;
    match requester {
        "grant" if steered => ended(u32::from(EXIT_GRANTED)),
        "refuse" if steered => ended(u32::from(EXIT_REFUSED)),
        "twelve" => ended(u32::from(EXIT_OTHER)),
        "still" => ended(STILL_ACTIVE_CODE),
        "deadline" => Ok(ConsentOutcome::Deadline),
        "failed" => Err(ConsoleError::AlreadyClosed),
        "named" if thread.name() == Some("desktop-consent") => ended(u32::from(EXIT_GRANTED)),
        _ => ended(u32::from(EXIT_OTHER)),
    }
}


fn held_launch(_session: u32, program: &str, _requester: &str, _minutes: u32, _wait: u32) -> Result<ConsentOutcome, ConsoleError> {
    let directory = Path::new(program);
    std::fs::write(directory.join("entered"), b"1").map_err(|_| ConsoleError::AlreadyClosed)?;
    let released = (0..POLL_ATTEMPTS).any(|_| {
        std::thread::sleep(Duration::from_millis(POLL_MILLIS));
        directory.join("release").exists()
    });
    released
        .then(|| ConsentOutcome::Ended(u32::from(EXIT_GRANTED)))
        .ok_or(ConsoleError::AlreadyClosed)
}


fn request(
    requester: &str,
    read: fn() -> Result<ActiveSession, ActiveSessionError>,
    recheck: fn() -> Result<ActiveSession, ActiveSessionError>,
) -> ConsentRequest {
    ConsentRequest {
        read,
        recheck,
        launch,
        open: Arc::new(AtomicBool::new(false)),
        program: PROGRAM.to_string(),
        requester: requester.to_string(),
        max_seconds: MAX_SECONDS,
    }
}


fn draw_fixed(buffer: &mut [u8]) -> Result<(), u32> {
    buffer.copy_from_slice(&CODE_ONE.to_le_bytes());
    Ok(())
}


const FIRST_CALL: u32 = 1;


const SECOND_CALL: u32 = 2;


const MAX_ACCEPTED: u32 = 4_293_999_999;


const REJECTED_LIMIT: u32 = 4_294_000_000;


fn draw_max(buffer: &mut [u8]) -> Result<(), u32> {
    buffer.fill(u8::MAX);
    Ok(())
}


fn draw_failed(_buffer: &mut [u8]) -> Result<(), u32> {
    Err(1)
}


fn ask_checking(title: &str, text: &str, code: &str, seconds: u32) -> Result<Answer, CodeDialogError> {
    let fits =
        title == PROMPT_TITLE && text.contains(code) && seconds == CONSENT_WAIT_SECONDS && text.contains("Requested by bob.") && text.ends_with(".");
    Ok(if fits { Answer::Match } else { Answer::Other })
}


fn ask_never(_title: &str, _text: &str, _code: &str, _seconds: u32) -> Result<Answer, CodeDialogError> {
    Ok(Answer::Match)
}


fn ask_error(_title: &str, _text: &str, _code: &str, _seconds: u32) -> Result<Answer, CodeDialogError> {
    Err(CodeDialogError::BadCode)
}


#[test]
fn the_requester_keeps_its_grammar_and_nothing_else() -> TestResult {
    assert_eq!(requester_text("bob@corp.example:8080/x=1+2|y-z_w"), "bob@corp.example:8080/x=1+2|y-z_w");
    assert_eq!(requester_text("bo\u{1b}[31mb\n%s &amp; \u{202e}<x>"), "bo31mbsampx");
    assert_eq!(requester_text("\u{1b}\n %s&"), "s");
    assert_eq!(requester_text("%&\n"), "unknown");
    assert_eq!(requester_text(""), "unknown");
    Ok(())
}


#[test]
fn a_huge_requester_is_cut_at_sixty_four_with_a_visible_mark() -> TestResult {
    let huge = "a".repeat(HUGE_REQUESTER_CHARS);
    let shown = requester_text(&huge);
    assert_eq!(shown, format!("{}...", "a".repeat(MAX_REQUESTER_CHARS)));
    let exact = "b".repeat(MAX_REQUESTER_CHARS);
    assert_eq!(requester_text(&exact), exact);
    Ok(())
}


#[test]
fn minutes_round_up_and_stay_in_range() -> TestResult {
    assert_eq!(minutes_of(0), 1);
    assert_eq!(minutes_of(1), 1);
    assert_eq!(minutes_of(SECONDS_PER_MINUTE), 1);
    assert_eq!(minutes_of(SECONDS_PER_MINUTE + 1), TWO_MINUTES);
    assert_eq!(minutes_of(MAX_SECONDS), EXPECTED_MINUTES);
    assert_eq!(minutes_of(u64::from(MAX_MINUTES) * SECONDS_PER_MINUTE), MAX_MINUTES);
    assert_eq!(minutes_of(u64::from(MAX_MINUTES) * SECONDS_PER_MINUTE + 1), MAX_MINUTES);
    assert_eq!(minutes_of(u64::MAX), MAX_MINUTES);
    Ok(())
}


#[test]
fn the_helper_minutes_are_a_whole_number_in_range() -> TestResult {
    assert_eq!(parse_minutes("1"), Some(1));
    assert_eq!(parse_minutes("480"), Some(MAX_MINUTES));
    for bad in ["0", "481", "-1", "", " 5", "5 ", "+5", "1.5", "x", "4294967296"] {
        assert_eq!(parse_minutes(bad), None, "{bad:?}");
    }
    Ok(())
}


#[test]
fn the_text_holds_the_fixed_sentences_the_requester_the_minutes_and_the_code() -> TestResult {
    let text = prompt_text("bob", FIVE_MINUTES, "123456");
    assert!(text.contains("Requested by bob."));
    assert!(text.contains("up to 5 minutes"));
    assert!(text.contains("Windows security prompt (UAC) may be visible to the remote user"));
    assert!(text.contains("No answer within 100 seconds is a refusal"));
    assert!(text.contains("click this box, type the code 123456 and press OK"));
    let hostile = prompt_text(&"%s\u{1b}x".repeat(HUGE_REQUESTER_CHARS), MAX_MINUTES, "123456");
    assert!(hostile.encode_utf16().count() < MAX_TEXT_UNITS);
    assert!(!hostile.contains('\u{1b}') && !hostile.contains('%'));
    Ok(())
}


#[test]
fn the_wait_is_the_dialog_deadline_plus_the_grace_and_below_the_remote_desktop_window() -> TestResult {
    assert_eq!(CONSENT_WAIT_SECONDS, PINNED_WAIT_SECONDS);
    assert_eq!(CONSENT_GRACE_SECONDS, PINNED_GRACE_SECONDS);
    assert_eq!(wait_millis(), MAX_CONSENT_WAIT_MILLIS);
    assert_eq!(wait_millis(), PINNED_WAIT_MILLIS);
    Ok(())
}


#[test]
fn the_code_is_six_digits_and_a_failed_draw_gives_none() -> TestResult {
    assert_eq!(draw_code(&mut draw_fixed)?, "123456");
    assert!(matches!(draw_code(&mut draw_failed), Err(CodeDrawError::Source { status: 1 })));
    Ok(())
}


#[test]
fn a_value_in_the_biased_tail_is_redrawn_and_a_source_that_only_rejects_is_a_named_error() -> TestResult {
    let mut calls = 0;
    let mut rejecting_once = |buffer: &mut [u8]| {
        calls += 1;
        buffer.copy_from_slice(&(if calls == FIRST_CALL { u32::MAX } else { CODE_ONE }).to_le_bytes());
        Ok(())
    };
    assert_eq!(draw_code(&mut rejecting_once)?, "123456");
    assert_eq!(calls, SECOND_CALL);
    let mut always = 0;
    let mut only_rejected = |buffer: &mut [u8]| {
        always += 1;
        draw_max(buffer)
    };
    assert!(matches!(
        draw_code(&mut only_rejected),
        Err(CodeDrawError::Exhausted { draws: MAX_CODE_DRAWS })
    ));
    assert_eq!(always, MAX_CODE_DRAWS);
    let mut edge = |buffer: &mut [u8]| {
        buffer.copy_from_slice(&(MAX_ACCEPTED).to_le_bytes());
        Ok(())
    };
    assert_eq!(draw_code(&mut edge)?, "999999");
    for rejected in [REJECTED_LIMIT, REJECTED_LIMIT + 1] {
        let mut calls_after = 0;
        let mut at_limit = |buffer: &mut [u8]| {
            calls_after += 1;
            buffer.copy_from_slice(&(if calls_after == FIRST_CALL { rejected } else { CODE_ONE }).to_le_bytes());
            Ok(())
        };
        assert_eq!(draw_code(&mut at_limit)?, "123456");
        assert_eq!(calls_after, SECOND_CALL);
    }
    Ok(())
}


#[test]
fn the_helper_exit_is_ten_only_for_a_match_and_eleven_only_for_a_refusal() -> TestResult {
    assert_eq!(helper_exit(&Ok(Answer::Match)), CODE_GRANTED);
    assert_eq!(helper_exit(&Ok(Answer::Mismatch)), CODE_REFUSED);
    assert_eq!(helper_exit(&Ok(Answer::Cancel)), CODE_REFUSED);
    assert_eq!(helper_exit(&Ok(Answer::Timeout)), CODE_OTHER);
    assert_eq!(helper_exit(&Ok(Answer::Other)), CODE_OTHER);
    assert_eq!(helper_exit(&Err(CodeDialogError::BadCode)), CODE_OTHER);
    Ok(())
}


#[test]
fn the_helper_shows_the_filtered_text_with_the_drawn_code_and_the_full_wait() -> TestResult {
    assert_eq!(run_helper("b\u{1b}ob%", "5", draw_fixed, ask_checking), EXIT_GRANTED);
    assert_eq!(run_helper("alice", "5", draw_fixed, ask_checking), EXIT_OTHER);
    Ok(())
}


#[test]
fn the_helper_refuses_bad_minutes_and_a_failed_draw_before_any_dialog() -> TestResult {
    assert_eq!(run_helper("bob", "0", draw_fixed, ask_never), EXIT_OTHER);
    assert_eq!(run_helper("bob", "481", draw_fixed, ask_never), EXIT_OTHER);
    assert_eq!(run_helper("bob", "x", draw_fixed, ask_never), EXIT_OTHER);
    assert_eq!(run_helper("bob", "5", draw_failed, ask_never), EXIT_OTHER);
    assert_eq!(run_helper("bob", "5", draw_fixed, ask_never), EXIT_GRANTED);
    assert_eq!(run_helper("bob", "5", draw_fixed, ask_error), EXIT_OTHER);
    Ok(())
}


#[test]
fn only_exit_ten_is_granted_and_only_eleven_is_refused() -> TestResult {
    assert_eq!(answer_of(SESSION_ID, &ended(u32::from(CODE_GRANTED))), PromptAnswer::Granted);
    assert_eq!(answer_of(SESSION_ID, &ended(u32::from(CODE_REFUSED))), PromptAnswer::Refused);
    for code in ENDED_OTHER_CODES {
        assert_eq!(answer_of(SESSION_ID, &ended(code)), PromptAnswer::Missing, "{code}");
    }
    assert_eq!(answer_of(SESSION_ID, &Ok(ConsentOutcome::Deadline)), PromptAnswer::Missing);
    assert_eq!(answer_of(SESSION_ID, &Err(ConsoleError::AlreadyClosed)), PromptAnswer::Missing);
    Ok(())
}


#[test]
fn the_same_user_needs_the_same_session_id_and_the_same_sid() -> TestResult {
    let before = good().map_err(|error| error.to_string())?;
    assert!(same_user(&before, &Ok(good().map_err(|error| error.to_string())?)));
    assert!(!same_user(&before, &Ok(other_session().map_err(|error| error.to_string())?)));
    assert!(!same_user(&before, &Ok(other_sid().map_err(|error| error.to_string())?)));
    assert!(!same_user(&before, &Err(SessionError::NoSession)));
    Ok(())
}


#[test]
fn the_users_word_is_granted_only_with_the_same_user_after_it() -> TestResult {
    assert_eq!(ask_consent(&request("grant", good, good)), PromptAnswer::Granted);
    assert_eq!(ask_consent(&request("refuse", good, good)), PromptAnswer::Refused);
    assert_eq!(ask_consent(&request("twelve", good, good)), PromptAnswer::Missing);
    assert_eq!(ask_consent(&request("still", good, good)), PromptAnswer::Missing);
    assert_eq!(ask_consent(&request("deadline", good, good)), PromptAnswer::Missing);
    assert_eq!(ask_consent(&request("failed", good, good)), PromptAnswer::Missing);
    Ok(())
}


#[test]
fn a_session_that_changed_while_the_prompt_was_open_never_grants() -> TestResult {
    assert_eq!(ask_consent(&request("grant", good, other_session)), PromptAnswer::Missing);
    assert_eq!(ask_consent(&request("grant", good, other_sid)), PromptAnswer::Missing);
    assert_eq!(ask_consent(&request("grant", good, nobody)), PromptAnswer::Missing);
    assert_eq!(ask_consent(&request("grant", good, unreadable)), PromptAnswer::Missing);
    assert_eq!(ask_consent(&request("refuse", good, other_session)), PromptAnswer::Refused);
    Ok(())
}


#[test]
fn nobody_selected_is_missing_and_no_prompt_is_launched() -> TestResult {
    assert_eq!(ask_consent(&request("grant", nobody, good)), PromptAnswer::Missing);
    assert_eq!(ask_consent(&request("grant", unreadable, good)), PromptAnswer::Missing);
    Ok(())
}


#[test]
fn a_prompt_already_open_is_busy_and_launches_nothing() -> TestResult {
    let taken = request("grant", good, good);
    let guard = take_prompt(&taken.open).ok_or("the first take failed")?;
    assert!(take_prompt(&taken.open).is_none());
    assert_eq!(ask_consent(&taken), PromptAnswer::Busy);
    assert!(taken.open.load(Ordering::SeqCst));
    drop(guard);
    assert!(!taken.open.load(Ordering::SeqCst));
    assert_eq!(ask_consent(&taken), PromptAnswer::Granted);
    assert!(!taken.open.load(Ordering::SeqCst));
    Ok(())
}


#[test]
fn a_prompt_that_ends_without_an_answer_releases_the_slot() -> TestResult {
    let missing = request("twelve", good, good);
    assert_eq!(ask_consent(&missing), PromptAnswer::Missing);
    assert!(!missing.open.load(Ordering::SeqCst));
    let nobody_there = request("grant", nobody, good);
    assert_eq!(ask_consent(&nobody_there), PromptAnswer::Missing);
    assert!(!nobody_there.open.load(Ordering::SeqCst));
    Ok(())
}


#[test]
fn the_prompt_runs_on_its_own_named_thread() -> TestResult {
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    let started = start_consent(spawn_named, request("named", good, good))?;
    assert_eq!(runtime.block_on(started)?, PromptAnswer::Granted);
    Ok(())
}


fn refuse_spawn(_name: &'static str, _job: Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()> {
    Err(std::io::Error::from(std::io::ErrorKind::OutOfMemory))
}


#[test]
fn a_refused_thread_is_a_named_error_and_no_answer() -> TestResult {
    let refused = start_consent(refuse_spawn, request("grant", good, good));
    assert!(matches!(refused, Err(BlockingError::Unavailable { .. })));
    Ok(())
}


#[test]
fn a_second_prompt_while_one_is_held_inside_the_launch_is_busy_and_is_served_once_it_ends() -> TestResult {
    let directory = tempfile::tempdir()?;
    let mut held = request("grant", good, good);
    held.launch = held_launch;
    held.program = directory.path().to_string_lossy().into_owned();
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    let first = start_consent(spawn_named, held.clone())?;
    let entered = (0..POLL_ATTEMPTS).any(|_| {
        std::thread::sleep(Duration::from_millis(POLL_MILLIS));
        directory.path().join("entered").exists()
    });
    assert!(entered);
    assert!(held.open.load(Ordering::SeqCst));
    assert_eq!(ask_consent(&held), PromptAnswer::Busy);
    std::fs::write(directory.path().join("release"), b"1")?;
    assert_eq!(runtime.block_on(first)?, PromptAnswer::Granted);
    assert!(!held.open.load(Ordering::SeqCst));
    assert_eq!(ask_consent(&held), PromptAnswer::Granted);
    Ok(())
}


#[test]
fn the_helper_word_is_reserved_and_parsed_with_its_two_arguments() -> TestResult {
    assert!(RESERVED_WORDS.contains(&CONSENT_WORD));
    let arguments: Vec<String> = [CONSENT_WORD, "bob", "5"].iter().map(ToString::to_string).collect();
    assert_eq!(
        parse_mode(&arguments)?,
        Mode::ConsentPrompt {
            requester: "bob".to_string(),
            minutes: "5".to_string()
        }
    );
    let short: Vec<String> = [CONSENT_WORD, "bob"].iter().map(ToString::to_string).collect();
    assert!(matches!(parse_mode(&short), Err(ServeError::Usage)));
    Ok(())
}


#[test]
fn the_helper_answer_is_the_process_exit_code() -> TestResult {
    for code in [EXIT_GRANTED, EXIT_REFUSED, EXIT_OTHER] {
        assert_eq!(exit_number(&Err(ServeError::ConsentAnswer(code))), code);
    }
    assert!(ServeError::ConsentAnswer(EXIT_GRANTED).to_string().contains("10"));
    Ok(())
}


#[cfg(not(windows))]
#[test]
fn the_helper_mode_only_runs_on_windows() -> TestResult {
    let arguments: Vec<String> = [CONSENT_WORD, "bob", "5"].iter().map(ToString::to_string).collect();
    assert!(matches!(agent_windows::serve::dispatch(&arguments), Err(ServeError::ConsentUnavailable)));
    assert_eq!(exit_number(&Err(ServeError::ConsentUnavailable)), 1);
    Ok(())
}
