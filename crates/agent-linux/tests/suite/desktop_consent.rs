use crate::support::{captured_logs, captured_logs_at, scoped_logging};
use crate::types::TestResult;
use agent_linux::desktop_consent::{
    answer_of, ask_consent, draw_code, notice_byte, notify_spec, notify_user, parse_notification_id, prompt_spec, prompt_text, requester_byte,
    requester_text, restrict, run_prompt_command, run_prompt_deadline, system_random, typed_code_matches, wait_exit, PromptAnswer,
    CONSENT_GRACE_SECONDS, CONSENT_WAIT_SECONDS, MAX_NOTICE_CHARS, MAX_NOTIFY_OUTPUT_BYTES, MAX_REQUESTER_CHARS, NOTICE_TITLE,
    NOTIFY_DEADLINE_SECONDS, NOTIFY_SEND_PATH, PROMPT_TITLE, SYSTEMD_RUN_PATH, ZENITY_PATH,
};
use agent_linux::error::SensorError;
use agent_linux::model::{CommandSpec, PromptReply};
use agent_linux::types::{PromptFuture, UpdateFuture};
use agent_linux::updates::child_environment;
use rustix::process::Pid;
use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;


const UID: u32 = 1000;


const SESSION: &str = "0123456789abcdef0123456789abcdef";


const CODE_VALUE: u32 = 123_456;


const DRAWS: usize = 10;


const CODE_DIGITS: usize = 6;


const REFUSED_ENTRIES: usize = 14;


const TYPED_ENTRIES: usize = 3;


const OVER_ENTRY: usize = 65;


const MAX_TEXT_LINE: usize = 80;


const TEXT_LINES: usize = 4;


const MAX_LONG_LINE: usize = 90;


const CODE: &str = "123456";


const REQUESTER: &str = "alice@example.org";


const SERVER_WINDOW_SECONDS: u64 = 125;


const ZENITY_TIMEOUT_CODE: i32 = 5;


const OTHER_CODE: i32 = 2;


const EXEC_FAILED_CODE: i32 = 203;


const REPLACE_ID: u32 = 7;


const FOUND_ID: u32 = 42;


const TAIL_ARGUMENTS: usize = 3;


const TRUNCATION_LENGTH: usize = 3;


const INVALID_BYTE: u8 = 0xff;


const TWO: usize = 2;


const PINNED_WAIT: u64 = 100;


const PINNED_GRACE: u64 = 5;


const PINNED_NOTIFY: u64 = 10;


const SERVER_MARGIN_SECONDS: u64 = 20;


const LONG_REQUESTER: usize = 10_000;


const SHORT_DEADLINE: Duration = Duration::from_millis(200);


const HANG_GUARD: Duration = Duration::from_secs(60);


const LONG_SLEEP: &str = "600";


const LONG_NOTICE: usize = 5_000;


const BIG_NOTIFICATION: u32 = 4_294_967_295;


const ESCAPE: char = '\u{1b}';


const RIGHT_TO_LEFT: char = '\u{202e}';


fn fixed_draw(buffer: &mut [u8]) -> std::io::Result<usize> {
    buffer.copy_from_slice(&CODE_VALUE.to_le_bytes());
    Ok(buffer.len())
}


fn failing_draw(_buffer: &mut [u8]) -> std::io::Result<usize> {
    Err(std::io::Error::other("no random"))
}


fn short_draw(_buffer: &mut [u8]) -> std::io::Result<usize> {
    Ok(1)
}


fn expected(spec: &CommandSpec, deadline: Duration) -> bool {
    *spec == prompt_spec(UID, SESSION, REQUESTER, CODE) && deadline == Duration::from_secs(CONSENT_WAIT_SECONDS + CONSENT_GRACE_SECONDS)
}


fn reply(code: Option<i32>, entry: &[u8]) -> PromptReply {
    PromptReply {
        exit: code,
        entry: entry.to_vec(),
    }
}


fn exit_with(spec: CommandSpec, deadline: Duration, code: Option<i32>, entry: &'static [u8]) -> PromptFuture {
    let answer = if expected(&spec, deadline) {
        Ok(reply(code, entry))
    } else {
        Err(SensorError::Exit(None))
    };
    Box::pin(async move { answer })
}


fn typed_code(spec: CommandSpec, deadline: Duration) -> PromptFuture {
    exit_with(spec, deadline, Some(0), b"123456\n")
}


fn typed_code_no_feed(spec: CommandSpec, deadline: Duration) -> PromptFuture {
    exit_with(spec, deadline, Some(0), b"123456")
}


fn typed_wrong(spec: CommandSpec, deadline: Duration) -> PromptFuture {
    exit_with(spec, deadline, Some(0), b"654321\n")
}


fn typed_nothing(spec: CommandSpec, deadline: Duration) -> PromptFuture {
    exit_with(spec, deadline, Some(0), b"\n")
}


fn exit_one(spec: CommandSpec, deadline: Duration) -> PromptFuture {
    exit_with(spec, deadline, Some(1), b"")
}


fn exit_five_with_code(spec: CommandSpec, deadline: Duration) -> PromptFuture {
    exit_with(spec, deadline, Some(ZENITY_TIMEOUT_CODE), b"123456\n")
}


fn exit_two(spec: CommandSpec, deadline: Duration) -> PromptFuture {
    exit_with(spec, deadline, Some(OTHER_CODE), b"123456\n")
}


fn killed_by_signal(spec: CommandSpec, deadline: Duration) -> PromptFuture {
    exit_with(spec, deadline, None, b"123456\n")
}


fn not_spawned(_spec: CommandSpec, _deadline: Duration) -> PromptFuture {
    Box::pin(async { Err(SensorError::Io(std::io::Error::other("no such file"))) })
}


fn deadline_passed(_spec: CommandSpec, _deadline: Duration) -> PromptFuture {
    Box::pin(async { Err(SensorError::Timeout) })
}


fn always_granted(_spec: CommandSpec, _deadline: Duration) -> PromptFuture {
    Box::pin(async { Ok(reply(Some(0), b"123456\n")) })
}


fn arguments_of(spec: &CommandSpec) -> Vec<String> {
    spec.arguments.iter().map(|argument| argument.to_string_lossy().into_owned()).collect()
}


fn refused_kill(_group: Pid) -> rustix::io::Result<()> {
    Err(rustix::io::Errno::SRCH)
}


fn plain(program: &str, arguments: &[&str]) -> CommandSpec {
    CommandSpec {
        program: PathBuf::from(program),
        arguments: arguments.iter().map(OsString::from).collect(),
        environment: Some(child_environment()),
        accepted_codes: Vec::new(),
        max_output: 0,
    }
}


#[test]
fn the_wait_budget_stays_below_the_server_window() -> TestResult {
    assert_eq!(CONSENT_WAIT_SECONDS, PINNED_WAIT);
    assert_eq!(CONSENT_GRACE_SECONDS, PINNED_GRACE);
    assert_eq!(
        SERVER_WINDOW_SECONDS.checked_sub(CONSENT_WAIT_SECONDS + CONSENT_GRACE_SECONDS),
        Some(SERVER_MARGIN_SECONDS)
    );
    assert_eq!(NOTIFY_DEADLINE_SECONDS, PINNED_NOTIFY);
    Ok(())
}


#[test]
fn the_prompt_runs_in_the_users_own_manager_with_every_path_a_const() -> TestResult {
    let spec = prompt_spec(UID, SESSION, REQUESTER, CODE);
    assert_eq!(spec.program, PathBuf::from("/usr/bin/systemd-run"));
    assert_eq!(spec.program, PathBuf::from(SYSTEMD_RUN_PATH));
    assert_eq!(spec.environment, Some(child_environment()));
    let text = prompt_text(REQUESTER, CODE);
    let expected_arguments = vec![
        "--machine=1000@.host".to_owned(),
        "--user".to_owned(),
        "--pipe".to_owned(),
        "--wait".to_owned(),
        "--quiet".to_owned(),
        "--collect".to_owned(),
        "--description=Ostyr consent prompt".to_owned(),
        format!("--unit=ostyr-consent-{SESSION}"),
        "-p".to_owned(),
        "RuntimeMaxSec=105".to_owned(),
        ZENITY_PATH.to_owned(),
        "--entry".to_owned(),
        "--no-markup".to_owned(),
        format!("--title={PROMPT_TITLE}"),
        format!("--text={text}"),
        "--ok-label=OK".to_owned(),
        "--cancel-label=Refuse".to_owned(),
        "--timeout=100".to_owned(),
    ];
    assert_eq!(arguments_of(&spec), expected_arguments);
    assert_eq!(ZENITY_PATH, "/usr/bin/zenity");
    assert!(text.contains(REQUESTER));
    assert!(text.ends_with("\nTo allow it, type the code 123456 and press OK"));
    assert!(text.lines().all(|line| line.len() <= MAX_TEXT_LINE));
    let long = prompt_text(&"a".repeat(LONG_REQUESTER), CODE);
    assert_eq!(long.lines().count(), TEXT_LINES);
    assert!(long.lines().all(|line| line.len() <= MAX_LONG_LINE));
    Ok(())
}


#[test]
fn a_requester_holding_option_text_stays_inside_the_one_text_argument() -> TestResult {
    let spec = prompt_spec(UID, SESSION, "--no-markup", CODE);
    let arguments = arguments_of(&spec);
    assert_eq!(arguments.iter().filter(|argument| argument.as_str() == "--no-markup").count(), 1);
    assert!(arguments
        .iter()
        .any(|argument| argument.starts_with("--text=") && argument.contains("--no-markup")));
    Ok(())
}


#[test]
fn the_requester_is_filtered_to_its_alphabet_and_cut_visibly() -> TestResult {
    assert_eq!(requester_text(REQUESTER), REQUESTER);
    assert_eq!(requester_text("a b\nc\td"), "abcd");
    assert_eq!(requester_text(&format!("x{ESCAPE}[31my{RIGHT_TO_LEFT}z<b>&")), "x31myzb");
    assert_eq!(requester_text(&format!("{ESCAPE}\n{RIGHT_TO_LEFT}")), "unknown");
    assert_eq!(requester_text(""), "unknown");
    let exact = "a".repeat(MAX_REQUESTER_CHARS);
    assert_eq!(requester_text(&exact), exact);
    let over = "a".repeat(MAX_REQUESTER_CHARS + 1);
    assert_eq!(requester_text(&over), format!("{exact}..."));
    let huge = requester_text(&"a".repeat(LONG_REQUESTER));
    assert_eq!(huge.len(), MAX_REQUESTER_CHARS + "...".len());
    assert!(huge.ends_with("..."));
    for character in "._@:+/=|-aZ9".chars() {
        assert!(requester_byte(character));
    }
    for character in [' ', '\'', '"', '`', '$', ';', '<', '\n', ESCAPE, RIGHT_TO_LEFT, 'é'] {
        assert!(!requester_byte(character), "{character:?}");
    }
    Ok(())
}


#[test]
fn a_hostile_requester_reaches_the_command_only_filtered() -> TestResult {
    let hostile = format!("bob{ESCAPE}[2J\n--title=x{RIGHT_TO_LEFT}`id`$(id);'\"");
    let spec = prompt_spec(UID, SESSION, &hostile, CODE);
    let text = arguments_of(&spec)
        .into_iter()
        .find(|argument| argument.starts_with("--text="))
        .ok_or("no text")?;
    assert!(text.contains("Requested by bob2J--title=xidid."));
    assert_eq!(text.lines().count(), TEXT_LINES);
    for forbidden in [ESCAPE, RIGHT_TO_LEFT, '`', ';', '\'', '"'] {
        assert!(!text.contains(forbidden), "{forbidden:?}");
    }
    assert_eq!(spec.arguments.len(), arguments_of(&prompt_spec(UID, SESSION, REQUESTER, CODE)).len());
    Ok(())
}


#[tokio::test]
async fn the_answer_is_the_exit_status_and_the_typed_code() -> TestResult {
    let _logs = scoped_logging();
    for run in [typed_code, typed_code_no_feed] {
        assert_eq!(ask_consent(run, fixed_draw, UID, SESSION, REQUESTER).await, PromptAnswer::Granted);
    }
    for run in [exit_one, typed_wrong, typed_nothing] {
        assert_eq!(ask_consent(run, fixed_draw, UID, SESSION, REQUESTER).await, PromptAnswer::Refused);
    }
    for run in [exit_five_with_code, exit_two, killed_by_signal, not_spawned, deadline_passed] {
        assert_eq!(ask_consent(run, fixed_draw, UID, SESSION, REQUESTER).await, PromptAnswer::Missing);
    }
    Ok(())
}


#[tokio::test]
async fn no_prompt_is_shown_without_a_drawn_code() -> TestResult {
    let _logs = scoped_logging();
    for draw in [failing_draw, short_draw] {
        assert_eq!(ask_consent(always_granted, draw, UID, SESSION, REQUESTER).await, PromptAnswer::Missing);
    }
    assert_eq!(draw_code(failing_draw), None);
    assert_eq!(draw_code(short_draw), None);
    assert_eq!(draw_code(fixed_draw).as_deref(), Some(CODE));
    Ok(())
}


#[test]
fn the_production_drawer_gives_six_digits_that_change() -> TestResult {
    let codes: Vec<String> = (0..DRAWS)
        .map(|_attempt| draw_code(system_random))
        .collect::<Option<_>>()
        .ok_or("no code")?;
    assert!(codes
        .iter()
        .all(|code| code.len() == CODE_DIGITS && code.bytes().all(|byte| byte.is_ascii_digit())));
    assert!(codes.iter().collect::<std::collections::BTreeSet<_>>().len() >= TWO);
    Ok(())
}


#[test]
fn only_the_exact_code_with_one_line_feed_at_most_matches() -> TestResult {
    let accepted: [&[u8]; TWO] = [b"123456", b"123456\n"];
    for entry in accepted {
        assert!(typed_code_matches(entry, CODE));
    }
    let arabic = "\u{661}\u{662}\u{663}\u{664}\u{665}\u{666}";
    let full_width = "\u{ff11}\u{ff12}\u{ff13}\u{ff14}\u{ff15}\u{ff16}";
    let refused: [&[u8]; REFUSED_ENTRIES] = [
        b"",
        b"\n",
        b"12345",
        b"1234567",
        b" 123456",
        b"123456 ",
        b"123456\n\n",
        b"123456\r\n",
        b"123456123456",
        b"1234\x0056",
        b"123456\x00",
        arabic.as_bytes(),
        full_width.as_bytes(),
        b"12345\n6",
    ];
    for entry in refused {
        assert!(!typed_code_matches(entry, CODE), "{entry:?}");
    }
    Ok(())
}


#[tokio::test]
async fn a_bad_user_or_session_is_refused_before_any_prompt() -> TestResult {
    let _logs = scoped_logging();
    for uid in [0, u32::MAX] {
        assert_eq!(
            ask_consent(always_granted, fixed_draw, uid, SESSION, REQUESTER).await,
            PromptAnswer::Missing
        );
    }
    for session in ["", "ABCDEF", "0123456789abcdef0123456789abcdeg", "0123456789abcdef0123456789abcdef0"] {
        assert_eq!(
            ask_consent(always_granted, fixed_draw, UID, session, REQUESTER).await,
            PromptAnswer::Missing
        );
    }
    assert_eq!(
        ask_consent(always_granted, fixed_draw, UID, SESSION, REQUESTER).await,
        PromptAnswer::Granted
    );
    Ok(())
}


#[test]
fn the_mapping_logs_no_requester_text_no_typed_text_and_no_code() -> TestResult {
    let secret = "zq9xk4";
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    let hostile = format!("{secret}{ESCAPE}[2J");
    let logs = captured_logs(|| {
        for run in [
            exit_five_with_code,
            not_spawned,
            deadline_passed,
            typed_wrong,
            typed_nothing,
            typed_code,
            exit_one,
            exit_two,
        ] {
            runtime.block_on(ask_consent(run, fixed_draw, UID, SESSION, &hostile));
        }
        runtime.block_on(ask_consent(always_granted, fixed_draw, 0, SESSION, &hostile));
        runtime.block_on(ask_consent(always_granted, failing_draw, UID, SESSION, &hostile));
        runtime.block_on(ask_consent(always_granted, short_draw, UID, SESSION, &hostile));
        let typed: [&[u8]; TYPED_ENTRIES] = [
            b"hunter2-typed-by-mistake",
            b"123456 hunter2-typed-by-mistake",
            b"hunter2-typed-by-mistake\n123456",
        ];
        for entry in typed {
            let outcome = answer_of(UID, CODE, Ok(reply(Some(0), entry)));
            assert_eq!(outcome, PromptAnswer::Refused);
        }
        assert_eq!(
            answer_of(UID, CODE, Ok(reply(Some(ZENITY_TIMEOUT_CODE), b"hunter2-typed-by-mistake"))),
            PromptAnswer::Missing
        );
    })?;
    assert!(!logs.is_empty());
    for forbidden in [secret, "hunter2", CODE, "123456", "654321"] {
        assert!(!logs.contains(forbidden), "{forbidden}");
    }
    assert!(!logs.contains(ESCAPE));
    Ok(())
}


#[test]
fn answers_map_one_to_one() -> TestResult {
    let _logs = scoped_logging();
    assert_eq!(answer_of(UID, CODE, Ok(reply(Some(0), b"123456\n"))), PromptAnswer::Granted);
    assert_eq!(answer_of(UID, CODE, Ok(reply(Some(0), b"123456"))), PromptAnswer::Granted);
    assert_eq!(answer_of(UID, CODE, Ok(reply(Some(0), b""))), PromptAnswer::Refused);
    assert_eq!(answer_of(UID, CODE, Ok(reply(Some(0), &[b'1'; OVER_ENTRY]))), PromptAnswer::Refused);
    assert_eq!(answer_of(UID, CODE, Ok(reply(Some(1), b"123456\n"))), PromptAnswer::Refused);
    for exit in [Some(0), Some(1), Some(ZENITY_TIMEOUT_CODE), Some(-1), None] {
        assert_eq!(answer_of(UID, CODE, Ok(reply(exit, &[b'1'; OVER_ENTRY]))), PromptAnswer::Refused);
    }
    assert_eq!(
        answer_of(UID, CODE, Ok(reply(Some(ZENITY_TIMEOUT_CODE), b"123456\n"))),
        PromptAnswer::Missing
    );
    assert_eq!(answer_of(UID, CODE, Ok(reply(Some(-1), b"123456\n"))), PromptAnswer::Missing);
    assert_eq!(
        answer_of(UID, CODE, Ok(reply(Some(EXEC_FAILED_CODE), b"123456\n"))),
        PromptAnswer::Missing
    );
    assert_eq!(answer_of(UID, CODE, Ok(reply(None, b"123456\n"))), PromptAnswer::Missing);
    assert_eq!(answer_of(UID, CODE, Err(SensorError::Timeout)), PromptAnswer::Missing);
    Ok(())
}


#[tokio::test]
async fn the_production_runner_returns_the_exit_code_and_the_bounded_output() -> TestResult {
    let truth = run_prompt_command(plain("/bin/true", &[]), HANG_GUARD).await?;
    assert_eq!((truth.exit, truth.entry.len()), (Some(0), 0));
    let falsehood = run_prompt_command(plain("/bin/false", &[]), HANG_GUARD).await?;
    assert_eq!(falsehood.exit, Some(1));
    let typed = run_prompt_command(plain("/bin/echo", &["123456"]), HANG_GUARD).await?;
    assert_eq!((typed.exit, typed.entry.as_slice()), (Some(0), &b"123456\n"[..]));
    let long = "a".repeat(LONG_REQUESTER);
    let over = run_prompt_command(plain("/bin/echo", &[long.as_str()]), HANG_GUARD).await?;
    assert_eq!(over.entry.len(), OVER_ENTRY);
    assert_eq!(answer_of(UID, &long, Ok(over)), PromptAnswer::Refused);
    assert!(matches!(
        run_prompt_command(plain("/nonexistent/zenity", &[]), HANG_GUARD).await,
        Err(SensorError::Io(_))
    ));
    Ok(())
}


#[tokio::test]
async fn a_prompt_left_open_is_killed_at_the_deadline() -> TestResult {
    let sleeping = plain("/bin/sleep", &[LONG_SLEEP]);
    assert!(matches!(run_prompt_deadline(sleeping, SHORT_DEADLINE).await, Err(SensorError::Timeout)));
    Ok(())
}


#[test]
fn the_group_is_killed_when_the_wait_is_dropped_and_not_after_a_reaped_child() -> TestResult {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let logs = captured_logs_at(tracing::Level::DEBUG, || {
        let outcome =
            runtime.block_on(async { tokio::time::timeout(SHORT_DEADLINE, wait_exit(plain("/bin/sleep", &[LONG_SLEEP]), refused_kill)).await });
        assert!(outcome.is_err());
    })?;
    assert_eq!(logs.matches("no process left").count(), 1);
    let after_exit = captured_logs_at(tracing::Level::DEBUG, || {
        let outcome = runtime.block_on(wait_exit(plain("/bin/true", &[]), refused_kill));
        assert!(matches!(outcome, Ok(PromptReply { exit: Some(0), .. })));
    })?;
    assert_eq!(after_exit.matches("no process left").count(), 0);
    Ok(())
}


fn notified_42(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    let well = spec == notify_spec(UID, "started", Some(REPLACE_ID)) && deadline == Duration::from_secs(NOTIFY_DEADLINE_SECONDS);
    Box::pin(async move {
        if well {
            Ok(b"42\n".to_vec())
        } else {
            Err(SensorError::Exit(None))
        }
    })
}


fn notified_fresh(spec: CommandSpec, _deadline: Duration) -> UpdateFuture {
    let well = spec == notify_spec(UID, "started", None);
    Box::pin(async move {
        if well {
            Ok(b"4294967295".to_vec())
        } else {
            Err(SensorError::Exit(None))
        }
    })
}


fn notify_garbage(_spec: CommandSpec, _deadline: Duration) -> UpdateFuture {
    Box::pin(async { Ok(b"not a number".to_vec()) })
}


fn notify_fails(_spec: CommandSpec, _deadline: Duration) -> UpdateFuture {
    Box::pin(async { Err(SensorError::Timeout) })
}


fn notify_always(_spec: CommandSpec, _deadline: Duration) -> UpdateFuture {
    Box::pin(async { Ok(b"1\n".to_vec()) })
}


#[tokio::test]
async fn a_notification_returns_its_id_and_a_failure_is_only_logged() -> TestResult {
    let _logs = scoped_logging();
    assert_eq!(notify_user(notified_42, UID, "started", Some(REPLACE_ID)).await, Some(FOUND_ID));
    assert_eq!(notify_user(notified_fresh, UID, "started", None).await, Some(BIG_NOTIFICATION));
    assert_eq!(notify_user(notify_garbage, UID, "started", None).await, None);
    assert_eq!(notify_user(notify_fails, UID, "started", None).await, None);
    assert_eq!(notify_user(notify_always, 0, "started", None).await, None);
    assert_eq!(notify_user(notify_always, u32::MAX, "started", None).await, None);
    assert_eq!(notify_user(notify_always, UID, "started", None).await, Some(1));
    Ok(())
}


#[test]
fn the_notification_is_persistent_critical_and_inert() -> TestResult {
    let spec = notify_spec(UID, "Session <b>open</b> & -x\u{1b}", Some(REPLACE_ID));
    assert_eq!(spec.program, PathBuf::from(SYSTEMD_RUN_PATH));
    assert_eq!(spec.max_output, MAX_NOTIFY_OUTPUT_BYTES);
    assert_eq!(spec.accepted_codes, [0]);
    assert_eq!(spec.environment, Some(child_environment()));
    let expected_arguments = vec![
        "--machine=1000@.host",
        "--user",
        "--pipe",
        "--wait",
        "--quiet",
        NOTIFY_SEND_PATH,
        "--urgency=critical",
        "--expire-time=0",
        "--hint=boolean:resident:true",
        "--print-id",
        "--replace-id=7",
        "--",
        NOTICE_TITLE,
        "Session bopen/b  -x",
    ];
    assert_eq!(arguments_of(&spec), expected_arguments);
    let fresh = arguments_of(&notify_spec(UID, "-x", None));
    assert!(!fresh.iter().any(|argument| argument.starts_with("--replace-id")));
    assert_eq!(fresh.get(fresh.len() - TAIL_ARGUMENTS).map(String::as_str), Some("--"));
    let long = arguments_of(&notify_spec(UID, &"a".repeat(LONG_NOTICE), None));
    assert_eq!(long.last().map(String::len), Some(MAX_NOTICE_CHARS + TRUNCATION_LENGTH));
    Ok(())
}


#[test]
fn a_notification_id_is_digits_only() -> TestResult {
    assert_eq!(parse_notification_id(b"42\n"), Some(FOUND_ID));
    assert_eq!(parse_notification_id(b"42"), Some(FOUND_ID));
    assert_eq!(parse_notification_id(b"4294967295\n"), Some(BIG_NOTIFICATION));
    for text in [
        &b""[..],
        b"\n",
        b"4294967296",
        b"00000000001",
        b"+4",
        b"-4",
        b"4 \n",
        b"4\n\n",
        &[INVALID_BYTE][..],
        b"4x",
    ] {
        assert_eq!(parse_notification_id(text), None, "{text:?}");
    }
    Ok(())
}


#[test]
fn restrict_cuts_after_filtering() -> TestResult {
    assert_eq!(restrict("a-b", requester_byte, TWO), "a-...");
    assert_eq!(restrict("a b", requester_byte, TWO), "ab");
    assert!(notice_byte('a') && notice_byte(' ') && notice_byte('~'));
    assert!(!notice_byte('<') && !notice_byte('>') && !notice_byte('&') && !notice_byte('\u{7f}') && !notice_byte('é'));
    Ok(())
}
