//! The consent prompt of a remote desktop order: the launcher in the agent and the helper mode that shows a typed-code dialog to the user in session.

use crate::error::SessionError;
use crate::types::{ActiveSessionFn, AskCodeFn, CodeDrawError, DrawFn, DrawSource, LaunchFn};
use agent_channel::blocking::start_on_thread;
use agent_channel::error::BlockingError;
use agent_channel::types::SpawnFn;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use sys_windows::consent_plan::CONSENT_WAIT_SECONDS;
use sys_windows::types::{Answer, ConsentOutcome};
use tracing::{info, warn};


/// How long past the dialog's own deadline the launcher waits for the helper to end (the dialog ends itself at `CONSENT_WAIT_SECONDS`).
pub const CONSENT_GRACE_SECONDS: u32 = 5;


pub const MILLIS_PER_SECOND: u32 = 1_000;


pub const SECONDS_PER_MINUTE: u64 = 60;


pub const MIN_MINUTES: u32 = 1;


pub const MAX_MINUTES: u32 = 480;


pub const MAX_REQUESTER_CHARS: usize = 64;


pub const TRUNCATION_MARK: &str = "...";


pub const UNKNOWN_REQUESTER: &str = "unknown";


pub const PROMPT_TITLE: &str = "Ostyr remote desktop request";


pub const CONSENT_THREAD: &str = "desktop-consent";


pub const EXIT_GRANTED: u8 = 10;


pub const EXIT_REFUSED: u8 = 11;


pub const EXIT_OTHER: u8 = 12;


pub const CODE_RANDOM_BYTES: usize = 4;


pub const CODE_SPACE: u32 = 1_000_000;


pub const MAX_CODE_DRAWS: u32 = 8;


/// What the user at the screen said; `Missing` is no answer (nobody to ask, the time ran out, the prompt failed); `Busy` is a prompt already open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptAnswer {
    Granted,
    Refused,
    Missing,
    Busy,
}


/// The one prompt that may be open: taken by `take_prompt`, released when the guard is dropped.
#[derive(Debug)]
pub struct PromptGuard {
    open: Arc<AtomicBool>,
}


impl Drop for PromptGuard {
    fn drop(&mut self) {
        self.open.store(false, Ordering::SeqCst);
    }
}


/// Everything a prompt needs (`recheck` is the lookup after the answer, the same one in production), owned so that it can move to its thread; no `Debug`, so the requester reaches no log.
#[derive(Clone)]
pub struct ConsentRequest {
    pub read: ActiveSessionFn,
    pub recheck: ActiveSessionFn,
    pub launch: LaunchFn,
    pub open: Arc<AtomicBool>,
    pub program: String,
    pub requester: String,
    pub max_seconds: u64,
}


/// The wait given to the launcher: the dialog's deadline plus the grace, in milliseconds.
pub fn wait_millis() -> u32 {
    (CONSENT_WAIT_SECONDS + CONSENT_GRACE_SECONDS) * MILLIS_PER_SECOND
}


/// `[A-Za-z0-9._@:+/=|-]`
pub fn requester_byte(character: char) -> bool {
    character.is_ascii_alphanumeric() || "._@:+/=|-".contains(character)
}


/// The requester kept to its grammar, cut at `MAX_REQUESTER_CHARS` with a visible mark, `unknown` when nothing is left.
pub fn requester_text(requester: &str) -> String {
    let kept: String = requester.chars().filter(|character| requester_byte(*character)).collect();
    if kept.is_empty() {
        UNKNOWN_REQUESTER.to_owned()
    } else if kept.chars().count() > MAX_REQUESTER_CHARS {
        kept.chars().take(MAX_REQUESTER_CHARS).chain(TRUNCATION_MARK.chars()).collect()
    } else {
        kept
    }
}


/// The signed session length as whole minutes rounded up, kept in `MIN_MINUTES..=MAX_MINUTES`.
pub fn minutes_of(max_seconds: u64) -> u32 {
    let minutes = max_seconds.div_ceil(SECONDS_PER_MINUTE);
    u32::try_from(minutes).map_or(MAX_MINUTES, |whole| whole.clamp(MIN_MINUTES, MAX_MINUTES))
}


/// The minutes argument of the helper, only when it is a whole number in range.
pub fn parse_minutes(text: &str) -> Option<u32> {
    text.bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| text.parse::<u32>().ok())
        .flatten()
        .filter(|minutes| (MIN_MINUTES..=MAX_MINUTES).contains(minutes))
}


/// The text of the dialog: fixed sentences, the filtered requester, the length and the code last.
pub fn prompt_text(requester: &str, minutes: u32, code: &str) -> String {
    format!(
        "A remote support session wants to see and control this screen.\nRequested by {}.\nIt may last up to {minutes} minutes. \
         A Windows security prompt (UAC) may be visible to the remote user.\nNo answer within {CONSENT_WAIT_SECONDS} seconds is a refusal.\n\
         To allow it, click this box, type the code {code} and press OK; Cancel refuses.",
        requester_text(requester)
    )
}


/// Six decimal digits from the random source by rejection sampling (no modulo bias); a failed draw or the draw cap gives a named error and no prompt.
pub fn draw_code(draw: DrawSource) -> Result<String, CodeDrawError> {
    let limit = u32::MAX / CODE_SPACE * CODE_SPACE;
    (0..MAX_CODE_DRAWS)
        .try_fold(None, |found: Option<u32>, _| {
            found.map_or_else(
                || {
                    let mut bytes = [0; CODE_RANDOM_BYTES];
                    draw(&mut bytes).map_err(|status| CodeDrawError::Source { status }).map(|()| {
                        let value = u32::from_le_bytes(bytes);
                        (value < limit).then_some(value)
                    })
                },
                |value| Ok(Some(value)),
            )
        })
        .and_then(|found| found.ok_or(CodeDrawError::Exhausted { draws: MAX_CODE_DRAWS }))
        .map(|value| format!("{:06}", value % CODE_SPACE))
}


/// The exit code of the helper: 10 only for the exact code, 11 for a wrong code or a refusal, 12 for everything else.
pub fn helper_exit(answer: &Result<Answer, sys_windows::types::CodeDialogError>) -> u8 {
    match answer {
        Ok(Answer::Match) => EXIT_GRANTED,
        Ok(Answer::Mismatch | Answer::Cancel) => EXIT_REFUSED,
        Ok(Answer::Timeout | Answer::Other) | Err(_) => EXIT_OTHER,
    }
}


/// The helper: re-checks both arguments, draws the code, shows the dialog and answers with its exit code; the code and the requester are never logged.
pub fn run_helper(requester: &str, minutes: &str, draw: DrawFn, ask: AskCodeFn) -> u8 {
    let drawn = draw_code(&mut |buffer: &mut [u8]| draw(buffer));
    if let Err(error) = &drawn {
        warn!(%error, "the consent code could not be drawn");
    }
    match (parse_minutes(minutes), drawn.ok()) {
        (Some(whole), Some(secret)) => {
            let text = prompt_text(requester, whole, &secret);
            helper_exit(&ask(PROMPT_TITLE, &text, &secret, CONSENT_WAIT_SECONDS))
        }
        _ => {
            warn!("the consent helper was refused: bad minutes or no code");
            EXIT_OTHER
        }
    }
}


/// Takes the one prompt slot; `None` when a prompt is open.
pub fn take_prompt(open: &Arc<AtomicBool>) -> Option<PromptGuard> {
    open.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
        .then(|| PromptGuard { open: Arc::clone(open) })
}


/// Granted only for exactly 10; 11 is a refusal; every other code, a deadline and any launch error is no answer, logged with the session id and the code only.
pub fn answer_of(session_id: u32, outcome: &Result<ConsentOutcome, sys_windows::types::ConsoleError>) -> PromptAnswer {
    match outcome {
        Ok(ConsentOutcome::Ended(code)) if *code == u32::from(EXIT_GRANTED) => PromptAnswer::Granted,
        Ok(ConsentOutcome::Ended(code)) if *code == u32::from(EXIT_REFUSED) => PromptAnswer::Refused,
        Ok(ConsentOutcome::Ended(code)) => {
            info!(session_id, code, "the consent prompt ended without an answer");
            PromptAnswer::Missing
        }
        Ok(ConsentOutcome::Deadline) => {
            info!(session_id, "the consent prompt reached its deadline");
            PromptAnswer::Missing
        }
        Err(error) => {
            warn!(session_id, %error, "the consent prompt could not run");
            PromptAnswer::Missing
        }
    }
}


/// Whether the user at the screen after the answer is the one the prompt was shown to: the same session id and the same SID.
pub fn same_user(before: &sys_windows::types::ActiveSession, after: &Result<sys_windows::types::ActiveSession, SessionError>) -> bool {
    after
        .as_ref()
        .is_ok_and(|now| now.session_id == before.session_id && now.sid == before.sid)
}


/// Selects the one user session, shows the prompt in it, and re-selects after a grant: a changed session, SID or a `LogonUI.exe` makes it no answer.
pub fn ask_consent(request: &ConsentRequest) -> PromptAnswer {
    match take_prompt(&request.open) {
        Some(_guard) => match crate::desktop_session::session_user(request.read) {
            Ok(before) => {
                let minutes = minutes_of(request.max_seconds);
                let outcome = (request.launch)(
                    before.session_id,
                    &request.program,
                    &requester_text(&request.requester),
                    minutes,
                    wait_millis(),
                );
                match answer_of(before.session_id, &outcome) {
                    PromptAnswer::Granted if !same_user(&before, &crate::desktop_session::session_user(request.recheck)) => {
                        warn!(session_id = before.session_id, "the session changed while the consent prompt was open");
                        PromptAnswer::Missing
                    }
                    answer => answer,
                }
            }
            Err(error) => {
                warn!(word = crate::desktop_session::session_word(&error), "no session for the consent prompt");
                PromptAnswer::Missing
            }
        },
        None => {
            info!("a consent prompt is already open");
            PromptAnswer::Busy
        }
    }
}


/// Runs `ask_consent` on its own named thread; the agent's other work never waits on it.
pub fn start_consent(
    spawn: SpawnFn,
    request: ConsentRequest,
) -> Result<impl Future<Output = Result<PromptAnswer, BlockingError>> + Unpin + Send, BlockingError> {
    start_on_thread(spawn, CONSENT_THREAD, move || ask_consent(&request))
}


#[cfg(windows)]
pub fn production_launch(
    session_id: u32,
    program: &str,
    requester: &str,
    minutes: u32,
    wait: u32,
) -> Result<ConsentOutcome, sys_windows::types::ConsoleError> {
    sys_windows::consent_launch::launch_consent_helper(session_id, program, requester, minutes, wait)
}


#[cfg(windows)]
pub fn production_request(requester: &str, max_seconds: u64, open: Arc<AtomicBool>) -> ConsentRequest {
    ConsentRequest {
        read: sys_windows::active_session::active_user_session,
        recheck: sys_windows::active_session::active_user_session,
        launch: production_launch,
        open,
        program: crate::install::PROGRAM_PATH.to_owned(),
        requester: requester.to_owned(),
        max_seconds,
    }
}


#[cfg(windows)]
pub fn run_helper_mode(requester: &str, minutes: &str) -> Result<(), crate::serve::ServeError> {
    Err(crate::serve::ServeError::ConsentAnswer(run_helper(
        requester,
        minutes,
        sys_windows::random::fill_random,
        sys_windows::code_dialog_native::ask_code,
    )))
}


#[cfg(not(windows))]
pub fn run_helper_mode(_requester: &str, _minutes: &str) -> Result<(), crate::serve::ServeError> {
    Err(crate::serve::ServeError::ConsentUnavailable)
}
