use crate::code_dialog::{check_text, MAX_TEXT_UNITS, MAX_TITLE_UNITS};
use crate::deadline::run_bounded;
use crate::range_workers::claim_worker;
use crate::types::{BoundedError, NoticeCall, NoticeError, RangeWorkers, SpawnFn};
use std::time::Duration;


/// `MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND | MB_TOPMOST`.
pub const NOTICE_STYLE: u32 = 0x0005_0040;


/// The shortest notice timeout: `0` would mean "never expires".
pub const MIN_NOTICE_SECONDS: u32 = 1;


/// The longest notice timeout.
pub const MAX_NOTICE_SECONDS: u32 = 120;


/// The marker `WTSSendMessageW` reads as "the calling session": never a session to notify.
pub const CURRENT_SESSION: u32 = u32::MAX;


/// The limit on one `WTSSendMessageW` call.
pub const NOTICE_DEADLINE: Duration = Duration::from_secs(10);


/// The most notice calls in flight, a worker that outlives its deadline included.
pub const MAX_NOTICE_WORKERS: usize = 4;


/// Characters of general category Cf (and the two line and paragraph separators): never shown in a notice.
pub const FORMAT_RANGES: &[(char, char)] = &[
    ('\u{ad}', '\u{ad}'),
    ('\u{600}', '\u{605}'),
    ('\u{61c}', '\u{61c}'),
    ('\u{6dd}', '\u{6dd}'),
    ('\u{70f}', '\u{70f}'),
    ('\u{890}', '\u{891}'),
    ('\u{8e2}', '\u{8e2}'),
    ('\u{180e}', '\u{180e}'),
    ('\u{200b}', '\u{200f}'),
    ('\u{2028}', '\u{2029}'),
    ('\u{202a}', '\u{202e}'),
    ('\u{2060}', '\u{2064}'),
    ('\u{2066}', '\u{206f}'),
    ('\u{feff}', '\u{feff}'),
    ('\u{fff9}', '\u{fffb}'),
    ('\u{110bd}', '\u{110bd}'),
    ('\u{110cd}', '\u{110cd}'),
    ('\u{13430}', '\u{1343f}'),
    ('\u{1bca0}', '\u{1bca3}'),
    ('\u{1d173}', '\u{1d17a}'),
    ('\u{e0001}', '\u{e0001}'),
    ('\u{e0020}', '\u{e007f}'),
];


fn forbidden(character: char) -> bool {
    character.is_control() || FORMAT_RANGES.iter().any(|(first, last)| (*first..=*last).contains(&character))
}


fn checked_text(what: &'static str, text: &str, max: usize) -> Result<Vec<u16>, NoticeError> {
    let units = check_text(what, text, max)?;
    if units.is_empty() {
        Err(NoticeError::Empty { what })
    } else if text.chars().any(forbidden) {
        Err(NoticeError::Forbidden { what })
    } else {
        Ok(units)
    }
}


/// The exact arguments of the `WTSSendMessageW` call: a session, two checked texts, the fixed style, a bounded timeout and `bWait` FALSE.
pub fn notice_call(session: u32, title: &str, text: &str, timeout_seconds: u32) -> Result<NoticeCall, NoticeError> {
    let timeout_ok = (MIN_NOTICE_SECONDS..=MAX_NOTICE_SECONDS).contains(&timeout_seconds);
    if session == CURRENT_SESSION {
        Err(NoticeError::BadSession)
    } else if !timeout_ok {
        Err(NoticeError::BadTimeout {
            min: MIN_NOTICE_SECONDS,
            max: MAX_NOTICE_SECONDS,
        })
    } else {
        Ok(NoticeCall {
            session,
            title: checked_text("title", title, MAX_TITLE_UNITS)?,
            text: checked_text("text", text, MAX_TEXT_UNITS)?,
            style: NOTICE_STYLE,
            timeout_seconds,
            wait: false,
        })
    }
}


/// Runs `work` on a bounded worker that holds a slot until it ends: at the cap nothing starts (`Busy`), a late worker keeps its slot and the answer is `Timeout`.
pub fn run_notice(
    deadline: Duration,
    workers: &RangeWorkers,
    spawn: SpawnFn,
    work: Box<dyn FnOnce() -> Result<(), NoticeError> + Send>,
) -> Result<(), NoticeError> {
    let claim = claim_worker(workers).ok_or(NoticeError::Busy { max: workers.cap })?;
    let held = Box::new(move || {
        let answer = work();
        drop(claim);
        answer
    });
    run_bounded(deadline, spawn, held).map_err(|error| match error {
        BoundedError::Timeout { millis } => NoticeError::Timeout { millis },
        BoundedError::WorkerFailed => NoticeError::WorkerFailed,
    })?
}
