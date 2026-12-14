use crate::desktop_handoff::valid_handoff_uid;
use crate::error::SensorError;
use crate::model::{CommandSpec, PromptReply};
use crate::sensor::{kill_group, spawn_spec, Spawned};
use crate::types::{DrawFn, KillFn, PromptFuture, PromptRunFn, UpdateRunFn};
use crate::updates::command;
use agent_command::action::valid_desktop_session_id;
use std::io;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::ChildStdout;


pub const SYSTEMD_RUN_PATH: &str = "/usr/bin/systemd-run";


pub const ZENITY_PATH: &str = "/usr/bin/zenity";


pub const NOTIFY_SEND_PATH: &str = "/usr/bin/notify-send";


/// How long the dialog waits for the user; below the 125 seconds the server waits for the claim (`remote_desktop::register`, 120 plus 5), mirrored by a test.
pub const CONSENT_WAIT_SECONDS: u64 = 100;


/// How long past the dialog's own timeout the unit and the outer deadline last.
pub const CONSENT_GRACE_SECONDS: u64 = 5;


pub const NOTIFY_DEADLINE_SECONDS: u64 = 10;


pub const MAX_REQUESTER_CHARS: usize = 64;


pub const MAX_NOTICE_CHARS: usize = 200;


/// Ten digits of a `u32` and a newline.
pub const MAX_NOTIFY_OUTPUT_BYTES: u64 = 11;


pub const MAX_NOTIFY_DIGITS: usize = 10;


pub const TRUNCATION_MARK: &str = "...";


pub const UNKNOWN_REQUESTER: &str = "unknown";


pub const PROMPT_TITLE: &str = "Ostyr remote desktop request";


pub const PROMPT_OK_LABEL: &str = "OK";


pub const PROMPT_REFUSE_LABEL: &str = "Refuse";


pub const NOTICE_TITLE: &str = "Ostyr remote desktop";


pub const UNIT_DESCRIPTION: &str = "Ostyr consent prompt";


/// The most the dialog may print back: the six digits, a line feed and room to be wrong; one byte more is refused.
pub const MAX_ENTRY_BYTES: u64 = 64;


pub const CODE_RANDOM_BYTES: usize = 4;


pub const CODE_SPACE: u32 = 1_000_000;


pub const UNIT_PREFIX: &str = "ostyr-consent-";


pub const EXIT_GRANTED: i32 = 0;


pub const EXIT_REFUSED: i32 = 1;


/// What the user at the screen said; `Missing` is no answer: no prompt could be shown, or the time ran out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptAnswer {
    Granted,
    Refused,
    Missing,
}


/// `[A-Za-z0-9._@:+/=|-]`
pub fn requester_byte(character: char) -> bool {
    character.is_ascii_alphanumeric() || "._@:+/=|-".contains(character)
}


/// Printable ASCII without the characters a notification body renders as markup.
pub fn notice_byte(character: char) -> bool {
    (' '..='~').contains(&character) && !"<>&".contains(character)
}


/// Keeps the allowed characters, then cuts at `limit` with a visible mark.
pub fn restrict(text: &str, allowed: fn(char) -> bool, limit: usize) -> String {
    let kept: String = text.chars().filter(|character| allowed(*character)).collect();
    if kept.chars().count() > limit {
        kept.chars().take(limit).chain(TRUNCATION_MARK.chars()).collect()
    } else {
        kept
    }
}


pub fn requester_text(requester: &str) -> String {
    let kept = restrict(requester, requester_byte, MAX_REQUESTER_CHARS);
    if kept.is_empty() {
        UNKNOWN_REQUESTER.to_owned()
    } else {
        kept
    }
}


pub fn prompt_text(requester: &str, code: &str) -> String {
    format!(
        "A remote support session wants to see and control this screen.\nRequested by {}.\n\
         No answer within {CONSENT_WAIT_SECONDS} seconds is a refusal.\nTo allow it, type the code {code} and press {PROMPT_OK_LABEL}",
        requester_text(requester)
    )
}


/// The user's own manager runs the dialog (it supplies the display and the bus, and sets uid, gid and groups); the unit is bounded by systemd as well and collected when it fails (a failed unit of that name would make the next run of it end with status 1, a false refusal).
pub fn prompt_spec(uid: u32, session_id: &str, requester: &str, code: &str) -> CommandSpec {
    let machine = format!("--machine={uid}@.host");
    let unit = format!("--unit={UNIT_PREFIX}{session_id}");
    let description = format!("--description={UNIT_DESCRIPTION}");
    let runtime = format!("RuntimeMaxSec={}", CONSENT_WAIT_SECONDS + CONSENT_GRACE_SECONDS);
    let title = format!("--title={PROMPT_TITLE}");
    let text = format!("--text={}", prompt_text(requester, code));
    let accept = format!("--ok-label={PROMPT_OK_LABEL}");
    let refuse = format!("--cancel-label={PROMPT_REFUSE_LABEL}");
    let timeout = format!("--timeout={CONSENT_WAIT_SECONDS}");
    let arguments = [
        machine.as_str(),
        "--user",
        "--pipe",
        "--wait",
        "--quiet",
        "--collect",
        description.as_str(),
        unit.as_str(),
        "-p",
        runtime.as_str(),
        ZENITY_PATH,
        "--entry",
        "--no-markup",
        title.as_str(),
        text.as_str(),
        accept.as_str(),
        refuse.as_str(),
        timeout.as_str(),
    ];
    command(SYSTEMD_RUN_PATH, &arguments, &[], 0)
}


/// Granted only when the dialog printed the code, with at most one line feed after it; the typed text may be a password typed by mistake and is never logged.
pub fn typed_code_matches(entry: &[u8], code: &str) -> bool {
    entry.strip_suffix(b"\n").unwrap_or(entry) == code.as_bytes()
}


/// An entry over the cap is refused first, whatever the exit or signal (the reader closes the pipe, so the child may die of SIGPIPE); exit 0 with the code is consent; exit 0 with any other text and exit 1 are refusals; 5 (zenity's timeout), a signal, a failed spawn or the deadline give no answer.
pub fn answer_of(uid: u32, code: &str, outcome: Result<PromptReply, SensorError>) -> PromptAnswer {
    match outcome {
        Ok(PromptReply { entry, .. }) if entry.len() > MAX_ENTRY_BYTES as usize => {
            tracing::info!(uid, "the consent prompt was answered with an over-long text");
            PromptAnswer::Refused
        }
        Ok(PromptReply {
            exit: Some(EXIT_GRANTED),
            entry,
        }) => {
            if typed_code_matches(&entry, code) {
                PromptAnswer::Granted
            } else {
                tracing::info!(uid, "the consent prompt was answered with another text");
                PromptAnswer::Refused
            }
        }
        Ok(PromptReply {
            exit: Some(EXIT_REFUSED), ..
        }) => PromptAnswer::Refused,
        Ok(_) => {
            tracing::info!(uid, "the consent prompt ended without an answer");
            PromptAnswer::Missing
        }
        Err(error) => {
            tracing::warn!(uid, %error, "the consent prompt could not run");
            PromptAnswer::Missing
        }
    }
}


/// Six decimal digits from the random source; a failed or short draw gives no code and no prompt.
pub fn draw_code(draw: DrawFn) -> Option<String> {
    let mut bytes = [0; CODE_RANDOM_BYTES];
    let drawn = draw(&mut bytes).ok().filter(|filled| *filled == CODE_RANDOM_BYTES);
    if drawn.is_none() {
        tracing::warn!("the consent code could not be drawn");
    }
    drawn.map(|_filled| format!("{:06}", u32::from_le_bytes(bytes) % CODE_SPACE))
}


/// The production `DrawFn`: the kernel's random source.
pub fn system_random(buffer: &mut [u8]) -> io::Result<usize> {
    rustix::rand::getrandom(buffer, rustix::rand::GetRandomFlags::empty()).map_err(io::Error::from)
}


/// Asks the user at the screen; the answer is the exit status of the dialog and the code typed into it, nothing else.
pub async fn ask_consent(run: PromptRunFn, draw: DrawFn, uid: u32, session_id: &str, requester: &str) -> PromptAnswer {
    if valid_handoff_uid(uid) && valid_desktop_session_id(session_id) {
        match draw_code(draw) {
            Some(code) => {
                let deadline = Duration::from_secs(CONSENT_WAIT_SECONDS + CONSENT_GRACE_SECONDS);
                answer_of(uid, &code, run(prompt_spec(uid, session_id, requester, &code), deadline).await)
            }
            None => PromptAnswer::Missing,
        }
    } else {
        tracing::warn!(uid, "the consent prompt was refused: bad user or session id");
        PromptAnswer::Missing
    }
}


/// At most `MAX_ENTRY_BYTES` plus one byte of the dialog's output; the pipe is closed as soon as they are read.
pub async fn read_entry(stdout: Option<ChildStdout>) -> io::Result<Vec<u8>> {
    let mut entry = Vec::new();
    for pipe in stdout.into_iter() {
        pipe.take(MAX_ENTRY_BYTES + 1).read_to_end(&mut entry).await?;
    }
    Ok(entry)
}


/// Waits for the child and returns its exit code and output; the group is killed on an early end and left alone once the child is reaped.
pub async fn wait_exit(spec: CommandSpec, kill: KillFn) -> Result<PromptReply, SensorError> {
    let Spawned {
        mut child,
        mut guard,
        stdout,
    } = spawn_spec(&spec, kill)?;
    let (waited, read) = tokio::join!(child.wait(), read_entry(stdout));
    let status = waited?;
    guard.group = None;
    Ok(PromptReply {
        exit: status.code(),
        entry: read?,
    })
}


/// The production `PromptRunFn` body: when the deadline passes the future is dropped, which kills the whole process group.
pub async fn run_prompt_deadline(spec: CommandSpec, deadline: Duration) -> Result<PromptReply, SensorError> {
    tokio::time::timeout(deadline, wait_exit(spec, kill_group))
        .await
        .map_err(|_| SensorError::Timeout)?
}


/// The production `PromptRunFn`.
pub fn run_prompt_command(spec: CommandSpec, deadline: Duration) -> PromptFuture {
    Box::pin(run_prompt_deadline(spec, deadline))
}


/// `systemd-run` of the user's manager running `notify-send`, replacing the notification `replace` when given.
pub fn notify_spec(uid: u32, text: &str, replace: Option<u32>) -> CommandSpec {
    let machine = format!("--machine={uid}@.host");
    let replacement = replace.map(|identifier| format!("--replace-id={identifier}"));
    let body = restrict(text, notice_byte, MAX_NOTICE_CHARS);
    let fixed = [
        machine.as_str(),
        "--user",
        "--pipe",
        "--wait",
        "--quiet",
        NOTIFY_SEND_PATH,
        "--urgency=critical",
        "--expire-time=0",
        "--hint=boolean:resident:true",
        "--print-id",
    ];
    let arguments: Vec<&str> = fixed
        .into_iter()
        .chain(replacement.as_deref())
        .chain(["--", NOTICE_TITLE, body.as_str()])
        .collect();
    command(SYSTEMD_RUN_PATH, &arguments, &[0], MAX_NOTIFY_OUTPUT_BYTES)
}


/// The notification id printed by `--print-id`: one to ten digits and an optional newline.
pub fn parse_notification_id(output: &[u8]) -> Option<u32> {
    let text = std::str::from_utf8(output).ok()?;
    let digits = text.strip_suffix('\n').unwrap_or(text);
    let fits = (1..=MAX_NOTIFY_DIGITS).contains(&digits.len()) && digits.bytes().all(|byte| byte.is_ascii_digit());
    digits.parse().ok().filter(|_| fits)
}


/// Shows a persistent notification on the user's screen and returns its id; a failure is logged with the uid only and never blocks the session.
pub async fn notify_user(run: UpdateRunFn, uid: u32, text: &str, replace: Option<u32>) -> Option<u32> {
    let shown = if valid_handoff_uid(uid) {
        match run(notify_spec(uid, text, replace), Duration::from_secs(NOTIFY_DEADLINE_SECONDS)).await {
            Ok(output) => parse_notification_id(&output),
            Err(_) => None,
        }
    } else {
        None
    };
    if shown.is_none() {
        tracing::warn!(uid, "the desktop notification was not shown");
    }
    shown
}
