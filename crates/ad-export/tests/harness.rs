#![cfg(target_os = "linux")]
#[path = "common/types.rs"]
mod types;


use ad_export::child::{
    act, bind_reply, child_main, current_thread_runtime, read_password, DONE, EXIT_FAILED, EXIT_OK, FLOOD_BYTE, GARBAGE, OVERFLOW_STACK_BYTES,
};
use ad_export::cli::{entry, exit_code, number, parse_arguments, parse_request, run_cli, EXIT_OUTCOME_FAILED, EXIT_USAGE};
use ad_export::directory::Deadlines;
use ad_export::error::{ChildError, CliError, EntryError};
use ad_export::isolate::{
    child_command, decide, default_isolation, default_isolation_from, parse_reply, Isolation, Limits, CHILD_ARGUMENT, DEADLINE_MILLIS,
    PRLIMIT_PROGRAM, REPLY_MAX_BYTES,
};
use ad_export::request::{encode_bind_frame, encode_frame, BindRequest, Reply, Request, FRAME_PREFIX_BYTES, PASSWORD_MAX_BYTES, REQUEST_MAX_BYTES};
use secrecy::{ExposeSecret, SecretString};
use std::io::{self, Cursor, Write};
use std::os::unix::process::ExitStatusExt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::process::ExitStatus;
use std::thread;
use std::time::Duration;
use types::TestResult;


const SMALL: u64 = 8;


const SEVEN: u8 = 7;


const BIG_TEXT: usize = 140_000;


const OVERSIZE_PREFIX: u32 = 4_097;


const BODY_PROMISED: u32 = 10;


const OVER_ONE_BYTE: u64 = 300;


const STACK_MARGIN: usize = 2;


const MILLIS_NUMBER: &str = "250";


const EXIT_SHIFT: i32 = 8;


const SIGKILL_STATUS: i32 = 9;


struct FailingWrite {
    fail_write: bool,
}


impl Write for FailingWrite {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if self.fail_write {
            Err(io::Error::other("write refused"))
        } else {
            Ok(buffer.len())
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::other("flush refused"))
    }
}


fn frame(request: &Request) -> Result<Vec<u8>, ChildError> {
    encode_frame(request, serde_json::to_vec)
}


fn failing_serializer(_request: &Request) -> serde_json::Result<Vec<u8>> {
    serde_json::from_slice::<u8>(b"").map(|_| Vec::new())
}


fn run_main(input: Vec<u8>) -> (u8, Vec<u8>) {
    let mut output = Vec::new();
    let code = child_main(&mut Cursor::new(input), &mut output);
    (code, output)
}


fn echo(text: &str) -> Request {
    Request::Echo { text: text.to_owned() }
}


#[test]
fn the_child_echoes_a_framed_request() -> TestResult {
    let (code, output) = run_main(frame(&echo("hello"))?);
    assert_eq!(code, EXIT_OK);
    assert_eq!(serde_json::from_slice::<Reply>(&output)?, Reply { text: "hello".to_owned() });
    Ok(())
}


#[test]
fn the_child_refuses_every_bad_frame() -> TestResult {
    let mut oversize = OVERSIZE_PREFIX.to_be_bytes().to_vec();
    oversize.extend_from_slice(&vec![b' '; OVERSIZE_PREFIX as usize]);
    let mut short = BODY_PROMISED.to_be_bytes().to_vec();
    short.extend_from_slice(b"{}");
    let body_of = |body: &[u8]| {
        let mut bytes = (body.len() as u32).to_be_bytes().to_vec();
        bytes.extend_from_slice(body);
        bytes
    };
    [
        Vec::new(),
        vec![0, 0],
        oversize,
        short,
        body_of(b"not json"),
        body_of(br#"{"Echo":{"text":"a","extra":1}}"#),
        body_of(br#"{"Unknown":null}"#),
    ]
    .into_iter()
    .for_each(|input| {
        let (code, output) = run_main(input);
        assert_eq!(code, EXIT_FAILED);
        assert!(output.is_empty());
    });
    assert_eq!(FRAME_PREFIX_BYTES, std::mem::size_of::<u32>());
    Ok(())
}


#[test]
fn every_hook_returns_in_process_with_small_parameters() -> TestResult {
    let mut sink = Vec::new();
    let big_stack = OVERFLOW_STACK_BYTES * STACK_MARGIN;
    let overflow = thread::Builder::new()
        .stack_size(big_stack)
        .spawn(|| act(Request::Overflow, &mut Vec::new()))?
        .join()
        .map_err(|_| "the overflow thread panicked")?;
    assert_eq!(overflow, Ok(Reply { text: DONE.to_owned() }));
    assert_eq!(act(Request::Memory { bytes: SMALL }, &mut sink), Ok(Reply { text: DONE.to_owned() }));
    assert_eq!(
        act(
            Request::Hang {
                millis: 0,
                note: String::new()
            },
            &mut sink
        ),
        Ok(Reply { text: DONE.to_owned() })
    );
    assert_eq!(act(Request::Exit { code: SEVEN }, &mut sink), Err(SEVEN));
    assert!(sink.is_empty());
    assert_eq!(act(Request::Flood { bytes: SMALL }, &mut sink), Ok(Reply { text: DONE.to_owned() }));
    assert_eq!(sink, vec![FLOOD_BYTE; SMALL as usize]);
    let mut garbage = Vec::new();
    assert_eq!(act(Request::Garbage, &mut garbage), Err(EXIT_OK));
    assert_eq!(garbage, GARBAGE);
    let panicked = catch_unwind(AssertUnwindSafe(|| act(Request::Panic, &mut Vec::new())));
    assert!(panicked.is_err());
    Ok(())
}


#[test]
fn a_refused_write_is_a_failed_exit() -> TestResult {
    let flood = act(Request::Flood { bytes: SMALL }, &mut FailingWrite { fail_write: true });
    let garbage = act(Request::Garbage, &mut FailingWrite { fail_write: true });
    assert_eq!(flood, Err(EXIT_FAILED));
    assert_eq!(garbage, Err(EXIT_FAILED));
    let request = frame(&echo("x"))?;
    assert_eq!(
        child_main(&mut Cursor::new(request.clone()), &mut FailingWrite { fail_write: true }),
        EXIT_FAILED
    );
    assert_eq!(
        child_main(&mut Cursor::new(request), &mut FailingWrite { fail_write: false }),
        EXIT_FAILED
    );
    Ok(())
}


#[test]
fn the_frame_is_a_big_endian_length_then_the_body_and_is_bounded() -> TestResult {
    let bytes = frame(&echo("a"))?;
    let body = serde_json::to_vec(&echo("a"))?;
    assert_eq!(bytes.get(..FRAME_PREFIX_BYTES), Some((body.len() as u32).to_be_bytes().as_slice()));
    assert_eq!(bytes.get(FRAME_PREFIX_BYTES..), Some(body.as_slice()));
    assert_eq!(frame(&echo(&"a".repeat(BIG_TEXT))), Err(ChildError::Failed));
    assert_eq!(encode_frame(&echo("a"), failing_serializer), Err(ChildError::Failed));
    let fitting = REQUEST_MAX_BYTES - serde_json::to_vec(&echo(""))?.len();
    assert!(frame(&echo(&"a".repeat(fitting))).is_ok());
    assert_eq!(frame(&echo(&"a".repeat(fitting + 1))), Err(ChildError::Failed));
    Ok(())
}


#[test]
fn the_command_line_names_every_hook_and_refuses_the_rest() -> TestResult {
    assert_eq!(parse_request("echo", "hi", "n"), Ok(echo("hi")));
    assert_eq!(parse_request("overflow", "x", "n"), Ok(Request::Overflow));
    assert_eq!(parse_request("garbage", "x", "n"), Ok(Request::Garbage));
    assert_eq!(parse_request("panic", "x", "n"), Ok(Request::Panic));
    assert_eq!(parse_request("memory", "8", "n"), Ok(Request::Memory { bytes: SMALL }));
    assert_eq!(
        parse_request("hang", "8", "n"),
        Ok(Request::Hang {
            millis: SMALL,
            note: "n".to_owned()
        })
    );
    assert_eq!(parse_request("flood", "8", "n"), Ok(Request::Flood { bytes: SMALL }));
    assert_eq!(parse_request("exit", "7", "n"), Ok(Request::Exit { code: SEVEN }));
    assert_eq!(parse_request("exit", &OVER_ONE_BYTE.to_string(), "n"), Err(CliError::Usage));
    assert_eq!(parse_request("memory", "x", "n"), Err(CliError::Usage));
    assert_eq!(parse_request("nothing", "1", "n"), Err(CliError::Usage));
    assert_eq!(number("1"), Ok(1));
    assert_eq!(number("-1"), Err(CliError::Usage));
    assert_eq!(exit_code("7"), Ok(SEVEN));
    Ok(())
}


fn arguments(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}


#[test]
fn the_arguments_default_the_parameter_and_the_deadline() -> TestResult {
    let (request, limits) = parse_arguments(&arguments(&["overflow"]))?;
    assert_eq!(request, Request::Overflow);
    assert_eq!(limits, Limits::default());
    assert_eq!(limits.deadline, Duration::from_millis(DEADLINE_MILLIS));
    assert_eq!(limits.reply_bytes, REPLY_MAX_BYTES);
    let (hang, timed) = parse_arguments(&arguments(&["hang", MILLIS_NUMBER, MILLIS_NUMBER, "marker"]))?;
    assert_eq!(
        hang,
        Request::Hang {
            millis: MILLIS_NUMBER.parse()?,
            note: "marker".to_owned()
        }
    );
    let (plain, _) = parse_arguments(&arguments(&["hang", MILLIS_NUMBER]))?;
    assert_eq!(
        plain,
        Request::Hang {
            millis: MILLIS_NUMBER.parse()?,
            note: String::new()
        }
    );
    assert_eq!(timed.deadline, Duration::from_millis(MILLIS_NUMBER.parse()?));
    assert_eq!(parse_arguments(&[]), Err(CliError::Usage));
    assert_eq!(parse_arguments(&arguments(&["hang", "1", "x"])), Err(CliError::Usage));
    assert_eq!(parse_arguments(&arguments(&["bogus"])), Err(CliError::Usage));
    assert!(CliError::Usage.to_string().starts_with("usage:"));
    Ok(())
}


fn untrusted() -> Isolation {
    Isolation {
        prlimit: PathBuf::from("/nonexistent/prlimit"),
        program: PathBuf::from("/nonexistent/program"),
    }
}


#[test]
fn every_outcome_line_is_written_and_a_refused_write_is_an_error() -> TestResult {
    let mut usage = Vec::new();
    assert_eq!(run_cli(&arguments(&[]), &mut usage, &untrusted())?, EXIT_USAGE);
    assert!(String::from_utf8(usage)?.starts_with("usage:"));
    let mut refused = Vec::new();
    assert_eq!(run_cli(&arguments(&["echo", "x"]), &mut refused, &untrusted())?, EXIT_OUTCOME_FAILED);
    assert_eq!(String::from_utf8(refused)?, "program_refused\n");
    assert!(run_cli(&arguments(&["echo"]), &mut FailingWrite { fail_write: true }, &untrusted()).is_err());
    assert!(run_cli(&arguments(&[]), &mut FailingWrite { fail_write: true }, &untrusted()).is_err());
    Ok(())
}


#[test]
fn the_entry_runs_the_child_or_the_parent() -> TestResult {
    let mut output = Vec::new();
    let child = entry(
        &arguments(&[CHILD_ARGUMENT]),
        Err(io::Error::other("no executable")),
        (&mut Cursor::new(frame(&echo("e"))?), &mut output),
    )?;
    assert_eq!(child, EXIT_OK);
    assert_eq!(serde_json::from_slice::<Reply>(&output)?.text, "e");
    let parent = entry(
        &arguments(&["echo"]),
        Err(io::Error::other("no executable")),
        (&mut Cursor::new(Vec::new()), &mut Vec::new()),
    );
    assert!(matches!(parent, Err(EntryError::Child(ChildError::Program))));
    let written = entry(
        &arguments(&["echo"]),
        Ok(PathBuf::from("/nonexistent/program")),
        (&mut Cursor::new(Vec::new()), &mut FailingWrite { fail_write: true }),
    );
    assert!(matches!(written, Err(EntryError::Write(_))));
    assert!(EntryError::Child(ChildError::Timeout).to_string().contains("deadline"));
    assert!(written.is_err());
    Ok(())
}


#[test]
fn the_default_isolation_is_prlimit_and_the_current_executable() -> TestResult {
    let isolation = default_isolation()?;
    assert_eq!(isolation.prlimit, PathBuf::from(PRLIMIT_PROGRAM));
    assert_eq!(isolation.program, std::env::current_exe()?);
    assert_eq!(default_isolation_from(Err(io::Error::other("none"))), Err(ChildError::Program));
    Ok(())
}


#[test]
fn the_command_binds_the_limits_and_carries_no_request() -> TestResult {
    let isolation = Isolation {
        prlimit: PathBuf::from(PRLIMIT_PROGRAM),
        program: PathBuf::from("/x/child"),
    };
    let command = child_command(&isolation);
    let words: Vec<String> = command.get_args().map(|word| word.to_string_lossy().into_owned()).collect();
    assert_eq!(command.get_program(), PRLIMIT_PROGRAM);
    assert_eq!(words, ["--as=268435456", "--stack=8388608", "--core=0", "--", "/x/child", CHILD_ARGUMENT]);
    Ok(())
}


#[test]
fn a_reply_that_is_not_one_reply_is_a_failure_with_fixed_text() -> TestResult {
    let secret = "PEERBYTES-9f3";
    let text = format!("{{\"text\":1,\"{secret}\":2}}");
    [text.as_bytes(), b"", b"{}", b"[]", br#"{"text":"a"}x"#].iter().for_each(|bytes| {
        let error = parse_reply(bytes);
        assert_eq!(error, Err(ChildError::Failed));
        assert!(!format!("{error:?}").contains(secret));
    });
    assert_eq!(parse_reply(br#"{"text":"a"}"#), Ok(Reply { text: "a".to_owned() }));
    let clean = ExitStatus::from_raw(0);
    let non_zero = ExitStatus::from_raw(i32::from(EXIT_FAILED) << EXIT_SHIFT);
    assert_eq!(decide(Ok(clean), br#"{"text":"a"}"#), Ok(Reply { text: "a".to_owned() }));
    assert_eq!(decide(Ok(clean), b"junk"), Err(ChildError::Failed));
    assert_eq!(decide(Ok(non_zero), br#"{"text":"a"}"#), Err(ChildError::Failed));
    assert_eq!(
        decide(Ok(ExitStatus::from_raw(SIGKILL_STATUS)), br#"{"text":"a"}"#),
        Err(ChildError::Failed)
    );
    assert_eq!(decide(Err(io::Error::other("wait refused")), br#"{"text":"a"}"#), Err(ChildError::Failed));
    assert_eq!(ChildError::Failed.to_string(), "the child failed");
    Ok(())
}


const INVALID_UTF8: [u8; 2] = [0xff, 0xfe];


const SECRET: &str = "child-test-password";


fn refused_url_request() -> BindRequest {
    BindRequest {
        url: "ldap://127.0.0.1".to_owned(),
        dn: "CN=x".to_owned(),
        ca: Vec::new(),
        deadlines: Deadlines::default(),
    }
}


fn password_frame(bytes: &[u8]) -> Vec<u8> {
    let mut frame = (bytes.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(bytes);
    frame
}


fn bind_input(password_part: &[u8]) -> Result<Vec<u8>, ChildError> {
    let mut input = frame(&Request::Bind(refused_url_request()))?;
    input.extend_from_slice(password_part);
    Ok(input)
}


#[test]
fn a_bind_request_runs_on_a_runtime_and_replies_with_the_outcome_label() -> TestResult {
    let (code, output) = run_main(bind_input(&password_frame(SECRET.as_bytes()))?);
    assert_eq!(code, EXIT_OK);
    assert_eq!(serde_json::from_slice::<Reply>(&output)?, Reply { text: "bad_url".to_owned() });
    assert!(!String::from_utf8(output)?.contains(SECRET));
    Ok(())
}


#[test]
fn a_bind_request_with_a_bad_password_frame_is_refused_before_any_work() -> TestResult {
    let long = vec![b'a'; PASSWORD_MAX_BYTES + 1];
    let mut truncated = (SECRET.len() as u32).to_be_bytes().to_vec();
    truncated.extend_from_slice(b"ab");
    [
        Vec::new(),
        vec![0, 0],
        password_frame(b""),
        password_frame(&long),
        truncated,
        password_frame(&INVALID_UTF8),
    ]
    .into_iter()
    .try_for_each(|part| -> TestResult {
        let (code, output) = run_main(bind_input(&part)?);
        assert_eq!(code, EXIT_FAILED);
        assert!(output.is_empty());
        Ok(())
    })
}


fn failing_runtime() -> io::Result<tokio::runtime::Runtime> {
    Err(io::Error::other("no runtime"))
}


#[test]
fn a_refused_runtime_and_the_bind_hook_in_act_are_failures() -> TestResult {
    let refused = bind_reply(failing_runtime, &refused_url_request(), SecretString::from(SECRET));
    assert_eq!(refused, Err(EXIT_FAILED));
    let worked = bind_reply(current_thread_runtime, &refused_url_request(), SecretString::from(SECRET));
    assert_eq!(worked, Ok(Reply { text: "bad_url".to_owned() }));
    assert_eq!(act(Request::Bind(refused_url_request()), &mut Vec::new()), Err(EXIT_FAILED));
    let password = read_password(&mut Cursor::new(password_frame(SECRET.as_bytes()))).map_err(|code| format!("exit {code}"))?;
    assert_eq!(password.expose_secret(), SECRET);
    Ok(())
}


#[test]
fn the_bind_frame_carries_the_password_second_and_refuses_an_unusable_one() -> TestResult {
    let request = refused_url_request();
    let bytes = encode_bind_frame(&request, SECRET, serde_json::to_vec)?;
    let body = serde_json::to_vec(&Request::Bind(request.clone()))?;
    let tail = bytes.get(FRAME_PREFIX_BYTES + body.len()..).ok_or("short frame")?;
    assert_eq!(tail, password_frame(SECRET.as_bytes()).as_slice());
    assert_eq!(encode_bind_frame(&request, "", serde_json::to_vec).err(), Some(ChildError::Failed));
    let long = "a".repeat(PASSWORD_MAX_BYTES + 1);
    assert_eq!(encode_bind_frame(&request, &long, serde_json::to_vec).err(), Some(ChildError::Failed));
    assert_eq!(encode_bind_frame(&request, SECRET, failing_serializer).err(), Some(ChildError::Failed));
    Ok(())
}


#[test]
fn the_request_debug_text_never_holds_the_password() -> TestResult {
    let text = format!("{:?}", Request::Bind(refused_url_request()));
    assert!(!text.contains(SECRET));
    Ok(())
}
